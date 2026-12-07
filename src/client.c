#include "platform.h"
#include "fastp2p.h"
#include "update.h"
#include "wire.h"
#include "quic.h"
#include "port_mapping.h"
#include "socks.h"
#include "stun.h"
#include "tcp_level.h"
#include "secure.h"
#include "sdwan.h"
#include "firewall.h"
#include "tcp_nat.h"
#include "config_internal.h"
#include "config_sync.h"
#include <ctype.h>
#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#if !defined(_WIN32)
#include <sys/resource.h>
#endif
#if defined(__linux__)
#include <linux/errqueue.h>
#endif
#include <curl/curl.h>
#include <openssl/rand.h>

#define NT 32
#define NA 64
#define NO 256
#define NP 16
#define NPK 32
#define NRL 32
/* Sessions this node is willing to relay for at once. */
#define RELAY_SESSION_LIMIT 4
#define SYM_WINDOW_MAX 50
#define TCP_PREDICT_PORTS 8
#define NS UINT64_C(1000000000)
#define MS UINT64_C(1000000)
#define PEER_PORT_MIN 1024u
#define PEER_PORT_COUNT (9999u - PEER_PORT_MIN + 1u)
/* A dial to the peer's shared listener answers within an RTT or is filtered; one
 * second is enough, and a silent ten-second wait only delayed the punch and let
 * the mapping it would use grow stale. */
#define TCP_DIRECT_WAIT (1 * NS)
/* Simultaneous open: both sides must be in SYN_SENT at the same instant, so a
 * refused dial is retried quickly and for the whole window rather than once.
 * A carrier NAT refuses in ~5 ms, so the retry interval is short; the jitter
 * keeps two peers from retrying in lockstep and missing each other. */
/* The two sides play different roles. The initiator dials a few times, which opens
 * its mapping and its filter for the peer, and then listens on the same port: a
 * peer behind a port-restricted carrier NAT can only reach a listener that has
 * already sent it something. The responder keeps dialling for the whole window,
 * because those dials are what the initiator's now-open filter lets through.
 * Dialling forever on both sides is worse than useless: a carrier NAT answers an
 * unknown 5-tuple with a reset, and that reset tears the peer's socket down just
 * as it was about to cross. */
#define TCP_PUNCH_ATTEMPTS 4u
#define TCP_PUNCH_ATTEMPTS_RESPONDER 400u
#define TCP_PUNCH_RETRY_MS 20u
#define TCP_PUNCH_RETRY_JITTER_MS 60u
/* Per-attempt wait for a non-blocking connect; a dropped dial must not eat the
 * whole retry budget the way a 3 s deadline would. */
#define TCP_PUNCH_ATTEMPT_MS 250u
/* How far a TCP dial walks around the port the peer reported: a carrier NAT picks
 * the mapping for a new destination out of a pool, so the reachable port is close
 * to, but not equal to, the one reported for a different destination.
 *
 * A cone mapping keeps one port for every destination, so its reported port is
 * the reachable one and a walk would only waste attempts; that is why this was
 * zero. A symmetric (NAT4) mapping allocates per destination, usually within a
 * small range of its previous choice, and then the reported port can never be
 * dialled. Walking is therefore limited to the case that needs it: only silent
 * (dropped) dials advance the window, and a refused one resets it because the
 * peer's NAT answered on the reported port. */
#define TCP_PUNCH_SCAN 32
/* A dial that is silently dropped means the advertised endpoint was measured
 * towards another destination and no longer maps to the peer. A refused dial is
 * the opposite: the NAT answers, so the endpoint is live and worth retrying for
 * the whole window. Give the silent case a few attempts, then ask for a fresh
 * offer instead of dialling a dead port for thirty seconds. */
#define TCP_PUNCH_STALE_ATTEMPTS 40u
/* A peer whose mapping changes per destination cannot be dialled on the port it
 * reported, and it cannot know the port it will use towards us. What still works
 * is opening our own port-restricted filter across a wide window: one SYN per
 * candidate port makes the NAT admit the peer's own simultaneous SYN from that
 * port, and then a listener on our advertised port accepts it. 256 ports each
 * side costs about half a second of SYNs, not a timeout per port. */
#define TCP_PUNCH_SPRAY 256
/* Window for a peer that published "moves, no step": its allocator is monotone, so
 * the useful ports are ahead of the observation, and the peers own array consumes
 * thousands of them per rotation. 8192 ahead is what FASTP2P_TCP_SPRAY allows an
 * operator anyway; this is only the default it replaces when the peer is
 * unpredictable. */
#define TCP_PUNCH_SPRAY_WIDE 8192u
/* How many ports of the ephemeral range one round sweeps when the peer's mapping moves
 * per destination. Nobody can predict that port (the advertised one was measured towards
 * the gateway), so the only way to reach it is to cover the range; but covering it in
 * order cost 2048 SYNs per round and reads as a port scan to every IDS and carrier
 * policer in the path. Each round takes a random window instead: a fraction of the
 * traffic, no cursor walking the whole range, and the same cumulative chance over a
 * long punch. FASTP2P_TCP_SWEEP raises the window ceiling, never the floor. */
#define TCP_SWEEP_MIN 160
#define TCP_SWEEP_MAX 540
/* Allocation samples taken towards the gateway probe port right before a punch:
 * three consecutive allocations are enough to tell a constant step from a random
 * one, and the newest sample is the base the peer's prediction starts from. */
#define TCP_ALLOC_SAMPLES 4u
/* A destination-dependent peer's punch is a guess, so the reported port gets only
 * a few attempts before the filter window is opened and the socket is parked. */
#define TCP_PUNCH_QUICK_ATTEMPTS 3u
/* A peer whose mapping is stable has one reachable port, so a silent dial means
 * the report is stale: retrying it for long is pointless, but a couple of seconds
 * covers a lost SYN. */
#define TCP_PUNCH_STABLE_ATTEMPTS 10u
/* Ports dialled from the peer's measured step; each one opens our filter towards
 * exactly the port its own allocator is about to use. */
#define TCP_PUNCH_PREDICT_PORTS 20
/* Dense contiguous forward span when predicting a stepped NAT4 peer: catches
 * background-traffic drift (e.g. median step +5 when true allocator step is +1)
 * without skipping intermediate ports. */
#define TCP_PUNCH_PREDICT_DENSE 128
#define TCP_PUNCH_PREDICT_SYMMETRIC 320
/* Extra ports sampled from non-overlapping peer_pool spans (multi-chunk NAT4). */
#define TCP_PUNCH_PREDICT_POOL_CAP 64u
/* Dial patience when our own NAT4 has a predictable step while the peer is
 * destination-dependent without a step: keep dialling the peer's exact reported
 * port long enough for the peer to open its predicted window and park listening
 * before falling back to a birthday spray. */
#define TCP_PUNCH_STEPPED_DIAL_ATTEMPTS 8u
#define TCP_PUNCH_STEPPED_ATTEMPT_MS 650u
/* Anti-parallel cross-diagonal simultaneous open when BOTH ends are stepped NAT4:
 * initiator scans forward 1..2*H while responder scans backward in two parity-flipped
 * halves (H..1 and 3*H+1..2*H+2) so every (a, b) drift with a+b <= H-2 intersects
 * at an exact 4-tuple regardless of parity. */
#define TCP_CROSS_HALF 64u
#define TCP_CROSS_PASSES 4u
#define TCP_PUNCH_OPEN_TTL 5
#define TCP_PUNCH_DEFAULT_TTL 64
#define TCP_PRESERVE_PORT_MIN 42000u
#define TCP_PRESERVE_PORT_SPAN 13001u
#define TCP_DRIFT_RATE_MAX 1024u
#define TCP_DRIFT_SHIFT_MAX 512u
/* Source-port array for the dialling side. A mapping that changes per destination
 * allocates one external port per (socket, destination) pair, so a single local
 * port gives the peer exactly one port to hit while the cone side's spray has to
 * land on that one - a lottery against 64511 ports. N local ports give the peer
 * N, and the spray only has to cover any of them. The first rotation uses
 * TCP_PUNCH_ARRAY ports and every spent rotation doubles that up to the ceiling,
 * because a wider array costs only descriptors and SYNs and only while the round
 * is already known to be missing. FASTP2P_TCP_ARRAY moves the ceiling (1..512) for
 * hosts that cannot afford the descriptors or the SYNs.
 *
 * Both numbers stay inside what a path tolerates, and the client keeps its own
 * simultaneous count far below it: operators size broadband and mobile NATs for at
 * least a few thousand concurrent connections per subscriber, but that budget is
 * shared with every other device in the household. TCP_ARRAY_CLIENT_LIMIT caps the
 * whole client at 512 simultaneous sockets, about a sixth of that floor, and the
 * spray itself opens one socket at a time, so a rotation is a burst of SYNs rather
 * than a standing load. */
#define TCP_PUNCH_ARRAY 64u
#define TCP_PUNCH_ARRAY_LIMIT 512u
/* How long one dialler rotation keeps its sockets in SYN_SENT. 250 ms closed every
 * socket before the first kernel SYN retransmit, so the carrier mapping each one
 * created was gone again by the time the opener's spray (or its retransmit) reached
 * it. A little over a second lets one retransmit fire and keeps the mappings alive
 * across the opener's spray pass. */
#define TCP_ARRAY_HOLD_MS 1800u
/* Opener spray sockets held in SYN_SENT per pass, how long a pass is held, and how
 * many passes a round may make. Each pass sprays across all blades and holds
 * a strided comb in SYN_SENT, with paced injection and FD-budget clamping. */
#define TCP_SPRAY_HOLD_MAX 512u
#define TCP_PINNED_SPRAY_MAX 1024u
#define TCP_HASHED_MULTISEQ_SPRAY_MAX 3072u
#define TCP_HASHED_MULTISEQ_CLIENT_LIMIT 3328u
#define TCP_SPRAY_HOLD_MS 1800u
#define TCP_FAST_SYM_HOLD_MS 800u
#define TCP_FAST_SYM_PASSES 36u
#define TCP_COMPACT_PBA_HOLD_MS 3600u
#define TCP_PINNED_HOLD_MS 26000u
#define TCP_SPRAY_PASSES 15u
#define TCP_SPRAY_FD_RESERVE 256u
#define TCP_SPRAY_BURST_TICK 128u
#define TCP_HASHED_MULTISEQ_BURST_TICK 384u
#define TCP_SUBPOOL_SAMPLE_DEADLINE_MS 950u
#define UDP_SUBPOOL_SAMPLE_DEADLINE_MS 350u
#define TCP_BLADE_STRIDE 32u
#define TCP_BLADE_AFFINITY_STRIDE 10u
#define TCP_SYM_BLADE_STRIDE 2u
#define TCP_BLADE_SUBPOOL_JUMP 8192u
#define TCP_BLADE_RATE_MAX 4000u
#define TCP_BLADE_RATE_MIN_DT_MS 500u
#define TCP_BLADE_RATE_MAX_DT_S 150u
#define TCP_BLADE_SAMPLE_DEADLINE_MS 1200u
#define TCP_BLADE_DIALER_START 256u
#define TCP_BLADE_OPENER_DEFER_MS 150u
/* Single-IP random-port NAT4 TCP birthday-paradox punching: dialer starts at
 * 256->512 source ports while opener sprays up to TCP_SPRAY_HOLD_MAX fresh
 * non-repeating pseudo-random ports per pass. */
#define TCP_BIRTHDAY_DIALER_START 256u
#define TCP_BIRTHDAY_ANCHOR_MAX 128u
#define NAT_PBA_MAX_SPAN 4096u
/* Descriptors the whole client may hold for source-port arrays at once. */
#define TCP_ARRAY_CLIENT_LIMIT 1280u
/* Pool publishing for a peer whose mapping moves. A carrier NAT hands a mapping out of
 * a small set, not out of the whole port range: measured on one mobile CGNAT, every
 * destination saw one of six public addresses, and the ports fell into two blocks of
 * 256 (0-255 and 8448-8703). The side that cannot be dialled therefore measures its own
 * pool - the addresses its witnesses saw, and the intervals its observed ports cluster
 * into - and publishes it; the other side sprays the product instead of guessing one
 * address. None of that is specific to those numbers: the intervals come out of the
 * samples (ports closer than TCP_POOL_GAP belong together), and the caps below bound the
 * product no matter what a peer publishes. */
#define TCP_POOL_ADDR_MAX 12
#define TCP_POOL_SPAN_MAX 6
#define DQ_QUEUE_MAX 6u
#define UDP_AUX_PROBES 3
#define UDP_CONE_MULTISEQ_PASSES 4u
#define UDP_CONE_MULTISEQ_ARRAY 32u
#define TCP_POOL_TARGET_MAX 4096
#define TCP_POOL_GAP 256
#define TCP_POOL_PAD 8
/* How long a re-measurement of the TCP mapping waits after being requested. Resolving
 * the witness names blocks the loop, so it is deferred to a moment when the control
 * channel has just been served: a gateway that misses a heartbeat closes the session,
 * and a closed session asks for another re-measurement - a loop that looks like the
 * node being kicked every couple of seconds. */
#define TCP_REPREPARE_DELAY_MS 5000u
/* Who sprays and who keeps dialling. A cone mapping has one reachable port, so
 * that side opens the window; a destination-dependent mapping cannot be dialled,
 * so that side keeps dialling the cone's stable port for the whole window. */
enum { TCP_PUNCH_AUTO, TCP_PUNCH_OPENER, TCP_PUNCH_DIALER };
/* A dialer gives up only when the peer's parked window is over: 120 silent dials
 * at the 250 ms attempt budget is the same thirty seconds the opener listens. */
#define TCP_DIALER_SILENT_LIMIT 120u
/* The opener spends two dials on the reported port and then opens the window;
 * every second spent dialling is a second its own SYN is filtered. */
#define TCP_OPENER_QUICK_ATTEMPTS 2u
/* Rounds a dialer keeps its local port before rotating it, so one lucky mapping
 * is reused but a hopeless one is abandoned. */
#define TCP_DIALER_PORT_ROUNDS 5u
/* How often an active tunnel proves it is still there. */
#define TCP_KEEPALIVE_MS 3000u
#define UDP_DIRECT_WAIT (1500 * MS)
#define NAT_FILTER_RETRY (30 * NS)
#define NAT_FILTER_REFRESH (3600 * NS)
#define NAT_FILTER_MAX_AGE (7200 * NS)
/* The path a client is measured on can change without anything local noticing: a laptop
 * that moves from Wi-Fi to a mobile network keeps its control connection while the
 * address the gateway sees becomes another one. Re-measuring the ladder periodically is
 * the only signal that covers that case, and one probe costs two datagrams. */
#define NAT_PATH_RECHECK (3600 * NS)
/* A carrier can flap between addresses; one ladder per ten seconds is plenty. */
#define NAT_PATH_SETTLE (10 * NS)
/* A peer whose mapping moves with every destination still allocates the next
 * port somewhere near the one it last reported. When the sample says only "it
 * moved a lot" - no direction, no step - the punch offers the peer a window
 * centred on that observation instead of guessing one side of it: a directional
 * guess is wrong half the time and wastes the entire burst. Every port in the
 * window is a real datagram, so this is also the cap a peer may ask for. */
#define SYM_WINDOW_HARD 128
#define UDP_MAPPING_PROBE_PORT 27180
#define UDP_MAPPING_SAMPLES 4
#define UDP_MAPPING_SAMPLE_WAIT (250 * MS)
/* Repeat the spray once. The repeat reuses the same destination ports, so it
 * does not multiply NAT mappings; it buys two things instead: a punch timestamp
 * that is a few hundred milliseconds off still lands inside an open filter, and
 * each side's own burst advances its allocator, so a mapping that moved into the
 * window after the first round can still be caught. */
#define SYM_SPRAY_ROUNDS 2
#define SYM_SPRAY_GAP (400 * MS)
#define UDP_PUNCH_READY_WAIT (1500 * MS)
#define UDP_PUNCH_ACK_WINDOW (2 * NS)
/* How long a multi-socket receiver waits for a confirmed lock-on (sub=1)
 * on any open candidate socket after seeing a blind sub=0 spray packet
 * before falling back to committing the sub=0 socket (for legacy peers). */
#define UDP_PUNCH_CONFIRM_WAIT (250 * MS)
#define UDP_PUNCH_NOMINATE_WAIT (120 * MS)
/* Local sockets the receiving side sprays from. A symmetric mapping allocates one
 * external port per (socket, destination), so N sockets offer the peer N ports to hit
 * instead of one; 16 is where the extra coverage stops paying for the extra datagrams,
 * and FASTP2P_UDP_ARRAY (2..64) moves it without a rebuild. */
#define UDP_PUNCH_ARRAY 16
#define UDP_PUNCH_ARRAY_LIMIT 384
/* One punching tunnel may hold this many extra sockets, and the whole client this many:
 * a hard-symmetric pair punches in both directions at the same time. */
#define UDP_PUNCH_CLIENT_ARRAY 48
/* Window ports each extra socket sprays, besides the observed one. */
#define UDP_PUNCH_EXTRA_WINDOW 4
/* Multi-blade CGNAT UDP punching: sample each blade's UDP STUN port right before
 * publishing, open a 64+1 socket contiguous source wall on the NAT4 side, and
 * spray a 4,096-port strided comb across all blades from the NAT3 peer. */
#define UDP_BLADE_PROBES_MAX 12u
#define UDP_BLADE_SAMPLE_DEADLINE_MS 600u
#define UDP_BLADE_ARRAY 64u
#define UDP_BLADE_CLIENT_ARRAY 128u
#define UDP_BLADE_STRIDE 32u
#define UDP_BLADE_AFFINITY_STRIDE 10u
#define BLADE_AFFINITY_SLOTS 8u
#define BLADE_AFFINITY_TTL (300 * NS)
#define UDP_BLADE_SLOTS_PER_BLADE 128u
#define UDP_BLADE_SPRAY_ROUNDS 4u
#define UDP_BLADE_SPRAY_GAP (500 * MS)
#define UDP_BLADE_SUBBURSTS 4u
#define UDP_BLADE_SYM_ARRAY 64u
#define UDP_BLADE_SYM_SLOTS_PER_BLADE 64u
#define UDP_BLADE_SYM_SPRAY_ROUNDS 4u
#define UDP_BLADE_SYM_SPRAY_GAP (500 * MS)
#define UDP_BLADE_SYM_SUBBURSTS 2u
#define UDP_BLADE_SYM_RX_SPAN 128u
#define UDP_BLADE_SYM_DEGRADED_ROUNDS 2u
#define UDP_BLADE_SYM_DEGRADED_SPAN 64u
#define UDP_SYM_RATE_MAX 1500u
#define UDP_EASY_SYM_ESCALATE_RATE 50u
/* Single-IP hard-symmetric (random port) UDP punching via birthday paradox:
 * open 255+1 source sockets on the NAT4 receiver and spray 256 fresh
 * non-repeating pseudo-random ports per pass (6 passes = 1,536 ports,
 * paced 350 ms apart) from the NAT3 peer -> 99.8% single-round hit rate. */
#define UDP_BIRTHDAY_ARRAY 255u
#define UDP_BIRTHDAY_CLIENT_ARRAY 512u
#define UDP_BIRTHDAY_SLOTS_PER_PASS 256u
#define UDP_BIRTHDAY_SPRAY_ROUNDS 6u
#define UDP_BIRTHDAY_SPRAY_GAP (350 * MS)
#define UDP_BIRTHDAY_KEEPALIVE_GAP (2 * NS)
/* NAT4 (Easy-Sym) <-> NAT4 (Hard-Sym) UDP birthday-paradox parameters:
 * use 127+1 sockets on the Hard-Sym receiver so each burst opens a 16-port
 * band (~2,032 packets/mappings, staying safely within carrier CGNAT quotas)
 * across the peer's directional window, and give an Easy-Sym sender 8 passes
 * (2,048 random ports) so all bands overlap with >92-98% single-round hits. */
#define UDP_BIRTHDAY_SYM_ARRAY 383u
#define UDP_BIRTHDAY_SYM_PBA_ARRAY 60u
#define UDP_BIRTHDAY_SYM_BAND 24u
#define UDP_BIRTHDAY_SYM_MAX_BANDS 6u
#define UDP_BIRTHDAY_SYM_SPAN (UDP_BIRTHDAY_SYM_BAND * UDP_BIRTHDAY_SYM_MAX_BANDS)
#define UDP_BIRTHDAY_SYM_SPRAY_ROUNDS 10u
#define UDP_BIRTHDAY_SYM_PACED_PASSES 6u
#define UDP_BIRTHDAY_SYM_PACED_SLOTS 24u
#define UDP_DUAL_HARD_TX_ARRAY 64u
#define UDP_DUAL_HARD_TX_SPAN 384u
#define UDP_DUAL_SEQ_PASSES 8u
#define UDP_DUAL_SEQ_BLOCKS 3u
#define UDP_DUAL_SEQ_HALF 64u
#define UDP_DYADIC_COMB_SLOTS 64u
#define UDP_DYADIC_COMB_PASSES 32u
#define UDP_DYADIC_COMB_TOTAL 2016u
#define UDP_DYADIC_COMB_GAP (120 * MS)
#define UDP_HASHED_MULTISEQ_RX_ARRAY 48u
#define UDP_HASHED_MULTISEQ_RX_ROUNDS 4u
#define UDP_HASHED_MULTISEQ_APDM_RX_ROUNDS 12u
#define UDP_HASHED_CROSS_PASSES 4u
#define UDP_HASHED_CROSS_GAP (250 * MS)
#define UDP_HASHED_MULTISEQ_TX_PASSES 64u
#define UDP_HASHED_MULTISEQ_TX_TOTAL 4032u
#define UDP_HASHED_MULTISEQ_TX_GAP (100 * MS)
#define WIRE_VERSION FASTP2P_VERSION
#define WIRE_PROTOCOL "fastp2p2"
/* A datagram larger than its buffer must be recognised as truncated instead of
 * being forwarded as a shorter payload. POSIX reports the real length when
 * MSG_TRUNC is passed; Windows fails the read with EMSGSIZE and gives none. */
#ifdef _WIN32
#define OP_MSG_TRUNC 0
#else
#define OP_MSG_TRUNC MSG_TRUNC
#endif
/* Tunnel frames.  Frames carrying application data or application control are
 * sealed with the session keys; handshake, keepalive and relay joining are
 * plaintext because they precede, or are handled outside, the session. */
enum {
    TUN_HELLO = 2,
    TUN_HELLO_ACK = 3,
    TUN_KEEPALIVE = 4,
    TUN_KEEPALIVE_ACK = 5,
    TUN_OPEN = 6,
    TUN_OPEN_ACK = 7,
    TUN_CLOSE = 8,
    TUN_DATA = 9,
    TUN_RELAY_JOIN = 10,
    TUN_RELAY_READY = 11,
    TUN_CERT_BIND = 12,
    TUN_SDWAN_IPV4 = 13,
    /* Detached-tunnel handshake: the owner asks whether the peer still uses a
     * tunnel before reclaiming it. An older peer ignores both frames, so no
     * acknowledgement ever arrives and nothing is reclaimed. */
    TUN_RELEASE = 14,
    TUN_RELEASE_ACK = 15
};
/* Control-plane push sub-codes between two clients. */
enum {
    PUSH_CONNECT = 1,
    PUSH_CONNECT_REPLY = 2,
    PUSH_APPS = 7,
    PUSH_READY = 8,
    PUSH_RULE = 9,
    PUSH_SESSION = 13,
    PUSH_SESSION_ACK = 14,
    PUSH_ONLINE = 15
};
enum { S_NONE, S_HANDSHAKE, S_TUNNEL, S_ACK, S_STREAM, S_UDP, S_CLOSING, S_FLOW };
/* Address-family bitmaps (SPEC). The gateway uses the same two values, so
 * these numbers are protocol, not local policy. */
enum { FAM_V4 = 1, FAM_V6 = 2, FAM_BOTH = 3 };
enum tunnel_state {
    T_FREE,
    /* While any address-family mapping probe is outstanding the tunnel sits in
     * this one state; the per-family probe machines carry the old
     * T_NAT_CONNECT/READ/UDP detail. */
    T_PROBE,
    T_TCP_SAMPLE,
    T_UDP_SAMPLE,
    T_NAT_CONNECT,
    T_NAT_READ,
    T_NAT_UDP,
    T_REPLY,
    T_TIME,
    T_TCP_CONNECT,
    T_TCP_DIRECT_CONNECT,
    T_TCP_DIRECT_ACK,
    T_HANDSHAKE,
    T_ACTIVE,
    T_PUNCH,
    T_UNDERLAY,
    T_UDP_DIRECT,
    T_QUIC,
    T_DIRECT
};
enum { TCP_PREDICT_NONE, TCP_PREDICT_OPEN, TCP_PREDICT_DIAL, TCP_PREDICT_PAIR };
enum { UDP_PUNCH_LEGACY, UDP_PUNCH_SEND, UDP_PUNCH_RECEIVE };
/* One address-family mapping probe. A dual-stack client runs the identical
 * sequence once per family, against the gateway's address of that family
 * (SPEC); a v4-only client keeps exactly one, which is the old behaviour.
 * The socket in `fd` is the source port the mapping was measured from, so it
 * doubles as the LAN/punch socket of that family until the tunnel adopts it. */
enum { PROBE_FREE = 0, PROBE_CONNECT, PROBE_READ, PROBE_UDP, PROBE_DONE };
typedef struct {
    int state;
    op_socket fd;
    uint16_t local_port, mapped_port;
    char mapped_ip[OP_ADDR_TEXT];
    char response[192];
    size_t response_len;
    uint64_t last_rx;
    /* Advisory families (anything but the primary one) get their own, shorter
     * budget so an unreachable v6 probe cannot hold up the v4 answer. */
    uint64_t deadline;
    /* A socket borrowed from the shared UDP listener: it must never be closed
     * here, because the peer listener owns it for the rest of the run. */
    int borrowed;
    int sample_udp_ports;
    uint16_t udp_ports[UDP_MAPPING_SAMPLES];
    uint32_t udp_ips[UDP_MAPPING_SAMPLES];
    uint64_t udp_server_ms[UDP_MAPPING_SAMPLES];
    int aux_opened;
    op_socket aux_fd[UDP_AUX_PROBES];
    uint16_t udp_aux_ports[UDP_AUX_PROBES];
    uint32_t udp_aux_ips[UDP_AUX_PROBES];
} nat_probe;
/* Per-family NAT classification state. Running the old single probe sequence
 * once per family is what keeps the IPv4 run byte-identical while letting IPv6
 * be measured the same way (SPEC). */
typedef struct {
    int phase, type;
    op_socket fd, fd2;
    uint16_t port, port2, second, local_port, local_port2;
    uint64_t deadline, measured_at;
    /* A probe can be lost while the gateway is busy accepting a burst of
     * reconnections, so an undetermined result is retried instead of being
     * reported as "unknown" on the first timeout. */
    int retries;
    /* 1 while fd is the shared UDP listener rather than a socket of our own: the
     * peer port owns it for the rest of the run, so it must never be closed here. */
    int shared;
    /* 1 when the last verdict was measured on the peer port, i.e. on the mapping an
     * operator actually has to open. */
    int measured_shared;
    /* Every gateway probe port lives on one address, so the ladder alone cannot see a
     * NAT that keys its mapping on the destination *address*: it looks like a cone
     * until a peer on another address punches at a port we never published. One
     * outside server settles it. dep_phase 1 = question in flight, addr_dep is the
     * verdict (1 the address follows the destination, 0 it holds, -1 unanswered).
     *
     * The question is asked for a symmetric mapping too, not only for a cone: "the
     * ports move" and "the address moves" are separate facts, and a pair that has to
     * collide ports can only do it while the address a peer sees is the one we
     * publish. ladder_done says the ladder itself has finished, so a late answer
     * knows whether it is filling in a verdict or completing one. */
    int dep_phase, dep_attempt, addr_dep, udp_addr_only, ladder_done;
    uint16_t dep_port;
    op_addr dep_addr;
    /* Which server was asked, so the log says who the verdict rests on. */
    char dep_host[254];
    /* The endpoint the gateway observed for us. The second-address answer is compared
     * against the whole of it: a NAT that keeps the port but changes the public address
     * leaves the peer dialling an address our mapping does not exist on. */
    op_addr observed;
    uint8_t dep_tid[FP_STUN_NONCE];
    uint64_t dep_deadline;
} nat_discovery;
typedef struct {
    int phase; /* 0 idle, 1 plain, 2 change-port, 3 change-ip */
    int server, count;
    op_addr addr[FP_STUN_MAX_SERVERS];
    /* The witness addresses are resolved one per tick into addr[] before the ladder starts:
     * eleven built-in names are eleven lookups, and a lookup blocks the loop the control
     * channel runs in, so the ladder waits instead of the loop stalling. */
    unsigned scan;
    uint64_t scan_at;
    int scanning, scan_done;
    op_socket fd;
    uint8_t tid[FP_STUN_NONCE];
    uint64_t deadline;
    op_addr mapped;  /* first mapping observed; the rest must match to be cone */
    int mapped_seen;
    int mapped_same; /* every server reported the same mapping */
    int port_changed, ip_changed;
    /* Only a reply from a different source shows a server honours the request;
     * a server advertising OTHER-ADDRESS also declares it implements change-ip.
     * Without either, a missing reply is not evidence of filtering. */
    int port_supported, ip_supported;
    /* 1 when the server reported exactly the address we sent from, i.e. the path
     * has no NAT translation and the level describes the host firewall. */
    int no_nat;
    /* One retransmission per phase: a single lost datagram (common right after
     * startup, while DNS and routing settle) must not throw away the mapping and
     * turn a measurable NAT into "unknown". */
    int retried;
    /* The probe borrowed the peer listener socket: its mapping is the port the
     * operator forwards, and that socket has to stay open when the probe ends. */
    int shared;
} nat_stun;
typedef struct {
    int level;
    uint64_t measured_at, next_at;
} nat_filter;
typedef struct {
    op_addr addr;
    uint16_t port;
    uint16_t local_port;
    uint16_t rate;
    uint64_t at;
} tcp_blade;
typedef struct {
    op_socket fd;
    uint64_t born_ns;
    uint8_t syn_recv_ext;
} tcp_spray_slot;
typedef struct {
    op_socket fd;
    op_socket fd_alt;
    uint8_t has_fd_alt;
    uint8_t borrowed_probe_fd;
    int subpool_mode;
    unsigned probe_count;
    unsigned blade_count;
    unsigned answered_blades;
    op_addr target[UDP_BLADE_PROBES_MAX];
    uint8_t tid[UDP_BLADE_PROBES_MAX][FP_STUN_NONCE];
    unsigned blade_idx[UDP_BLADE_PROBES_MAX];
    uint8_t blade_done[TCP_POOL_ADDR_MAX];
    op_addr blade_mapped[TCP_POOL_ADDR_MAX];
} udp_blade_sample;
typedef struct {
    int state, server, initiator, transport, notified;
    int tcp_v2, tcp_punch_immediate;
    uint16_t tcp_direct_port, udp_direct_port, udp_reverse_port, udp_reverse_port6;
    int skip_udp_direct, udp_reverse6_retry, udp_reverse6_supported;
    unsigned tcp_attempts;
    /* Consecutive silent (timed-out) dials: a refused one resets it, because a
     * NAT that answers is worth retrying while a silent one is not. */
    unsigned tcp_timeouts;
    /* The peer measured a mapping that changes per destination (NAT4): the port
     * it published belongs to another destination, so it cannot be dialled. */
    int peer_tcp_dependent;
    /* TCP_PUNCH_* role for this round, and the gateway's start timestamp (ns). */
    int punch_role;
    uint64_t punch_at, punch_fire_mono;
    int punch_delay_set;
    /* Local port this tunnel asked its probe to bind, so a dialer keeps one. */
    uint16_t prefer_local_port;
    uint64_t tcp_attempt_deadline, tcp_retry_at;
    fp_tcp_family *tcp_sample;
    /* 1 while tcp_sample measures allocations rather than destinations. */
    int tcp_sample_alloc, tcp_sample_blades, tcp_sample_subpools;
    unsigned tcp_mapping, peer_tcp_mapping;
    /* Signed port step of our own / the peer's allocator; 0 when no constant
     * step was observed (random allocation), which is the NAT4 case we cannot
     * predict. */
    int tcp_step, peer_tcp_step;
    int tcp_step_strict, peer_tcp_step_strict;
    uint16_t tcp_last_port, peer_tcp_last_port;
    unsigned tcp_rate, peer_tcp_rate;
    uint64_t peer_tcp_learned_at;
    uint64_t tcp_sample_at, udp_sample_at;
    int spray_affinity_blade;
    unsigned spray_affinity_slots;
    /* The pool this host measured for itself, from the probe that walked every distinct
     * destination from its own punch port: the addresses it is published on and the port
     * intervals those observations clustered into. Published to the peer so it can spray
     * the product instead of one address. */
    op_addr pool_addrs[TCP_POOL_ADDR_MAX];
    unsigned pool_addr_count;
    uint16_t pool_lo[TCP_POOL_SPAN_MAX], pool_hi[TCP_POOL_SPAN_MAX];
    unsigned pool_span_count;
    int pool_dir;
    tcp_blade pool_blades[TCP_POOL_ADDR_MAX];
    unsigned pool_blade_count;
    /* The pool a peer with a moving mapping published: the addresses it was seen at and
     * the port intervals those observations cluster into. Empty means it published none
     * (an older build, or a mapping stable enough not to need one). */
    op_addr peer_pool_addrs[TCP_POOL_ADDR_MAX];
    unsigned peer_pool_addr_count;
    uint16_t peer_pool_lo[TCP_POOL_SPAN_MAX], peer_pool_hi[TCP_POOL_SPAN_MAX];
    unsigned peer_pool_span_count;
    int peer_pool_dir;
    uint64_t peer_pool_learned_at;
    tcp_blade peer_blades[TCP_POOL_ADDR_MAX];
    unsigned peer_blade_count;
    uint64_t peer_blades_at;
    /* How far the dial has walked around the port the peer reported. A carrier NAT
     * allocates the mapping for a new destination from a pool, so the port that is
     * reachable from this side is near, but not equal to, the reported one. */
    int tcp_scan;
    int peer_tcp_pair, peer_tcp_addr_only, peer_tcp_dest_hashed, peer_tcp_multi_subpool;
    int own_tcp_multi_subpool, tcp_predict_role, tcp_predict_ready, tcp_predict_ready_sent;
    uint32_t punch_seed;
    unsigned punch_round;
    int tcp_peer_ip_verified;
    uint64_t tcp_predict_wait, tcp_predict_until;
    unsigned tcp_candidate_count;
    int udp_seen_logged;
    uint16_t tcp_candidate_ports[1 + TCP_PREDICT_PORTS];
    op_socket tcp_candidates[1 + TCP_PREDICT_PORTS];
    /* Dialler-side source-port array: one socket per local port, all dialling the
     * peer's one stable endpoint. `array_slots` is what the client-wide budget was
     * charged, so closing the array returns exactly that. */
    op_socket *array;
    unsigned array_count, array_slots, array_width;
    uint64_t array_until;
    uint8_t array_syn_recv_ext, fd_syn_recv_ext;
    /* Opener-side spray sockets kept in SYN_SENT. Closing them right after the SYN
     * left nothing to answer the peer's simultaneous-open SYN-ACK: the kernel sent an
     * RST and the peer saw its array socket connect and die in the same instant.
     * Charged against the same client-wide budget as the dialler array. */
    tcp_spray_slot *spray;
    unsigned spray_count, spray_cap, spray_slots, spray_passes;
    uint64_t spray_until;
    int spray_deferred;
    unsigned spray_plan_total, spray_plan_cursor, spray_plan_per_blade, spray_plan_pass;
    double spray_plan_elapsed_s;
    double spray_plan_pool_elapsed_s;
    double spray_launch_elapsed_s;
    int spray_plan_birthday;
    unsigned spray_plan_anchor_prefix;
    unsigned spray_plan_pinned_prefix;
    unsigned spray_plan_pinned_targets;
    unsigned spray_plan_pinned_shards;
    unsigned spray_plan_pool_prefix;
    uint16_t spray_anchor_ports[TCP_BIRTHDAY_ANCHOR_MAX];
    uint16_t spray_local_ports[32];
    uint16_t tcp_own_pba_lo, tcp_own_pba_hi, peer_tcp_pba_lo, peer_tcp_pba_hi;
    uint16_t tcp_own_pba_tip1, tcp_own_pba_tip2, peer_tcp_pba_tip1, peer_tcp_pba_tip2;
    uint16_t peer_multi_pba_lo[4], peer_multi_pba_hi[4];
    uint8_t peer_multi_pba_count, peer_mod_step, peer_mod_rem;
    uint8_t peer_e2e_hops, same_cgn_pool;
    char peer_cgn_wan_ip[OP_ADDR_TEXT];
    uint16_t peer_cgn_wan_port;
    op_socket cgn_sidecar_fd;
    int cgn_sidecar_state;
    op_buffer cgn_sidecar_rx, cgn_sidecar_tx;
    op_socket cgn_udp_sidecar_fd;
    opq *cgn_quic;
    uint64_t cgn_sidecar_due_at;
    uint64_t cgn_udp_next_tx_at;
    uint64_t spray_next_subburst_ns;
    uint16_t peer_pba_size;
    uint16_t peer_return_ms;
    uint16_t rtt_var_ms;
    uint16_t tcp_birthday_seed, tcp_birthday_step;
    unsigned tcp_birthday_cursor;
    int tcp_comb_step_small;
    op_socket fd, listen_fd, alternate_fd;
    uint64_t alternate_deadline;
    uint64_t id, peer_id, deadline, at, last_rx, last_hb, punch_next, punch_started;
    uint64_t last_session_push, silent_logged, last_payload, active_since, detached_at;

    /* Detached-tunnel reclamation handshake (see TUN_RELEASE). */
    uint64_t release_sent;
    int released;
    /* Peer's predicted mapping window: base port, direction and width. A
     * symmetric peer changes port per destination, so the peer tells us
     * where its next mapping is likely to land and we spray that range.
     * `sym_split` marks a window centred on `sym_base` (direction unknown,
     * used for a peer with an unpredictable step); otherwise the window starts
     * one port past `sym_base` and walks in the `sym_up` direction. */
    uint16_t sym_base, sym_count, sym_alt_base, sym_seq_alt, own_sym_alt_base;
    int sym_up, sym_sprayed, sym_split, sym_escalated, sym_dual_seq, own_sym_dual_seq, own_udp_escalated;
    uint16_t own_udp_seq_q[DQ_QUEUE_MAX], peer_udp_seq_q[DQ_QUEUE_MAX];
    unsigned own_udp_seq_q_count, peer_udp_seq_q_count;
    uint64_t sym_spray_at;
    int udp_punch_order, udp_punch_kind, udp_punch_role, udp_punch_ready;
    /* The window the *peer* offered: 1 directional, 2 centred, 0 none. The role
     * decision needs the peer's shape, not our own - reading udp_punch_kind here
     * made every cone initiator facing a symmetric peer fall back to the single
     * packet a symmetric NAT never maps to us. */
    int udp_peer_kind;
    /* One diagnostic line per tunnel, emitted before its first packet. */
    int punch_logged;
    /* Diagnostics only: datagrams accepted from the socket, and the first one seen
     * so a filtered direction can be told apart from one that never sent. */
    unsigned punch_rx_total;
    int punch_rx_logged, punch_tx_logged;
    int udp_dual_punch, udp_peer_cone;
    int udp_own_addr_only, peer_udp_addr_only, peer_udp_dest_hashed;
    int own_udp_split_eim, peer_udp_split_eim;
    uint16_t own_udp_split_eim_ports[4], peer_udp_split_eim_ports[4];
    unsigned own_udp_split_eim_count, peer_udp_split_eim_count;
    uint16_t udp_own_pba_lo, udp_own_pba_hi, peer_udp_pba_lo, peer_udp_pba_hi;
    uint16_t udp_own_pba_tip1, udp_own_pba_tip2, peer_udp_pba_tip1, peer_udp_pba_tip2;
    uint16_t peer_udp_multi_pba_lo[4], peer_udp_multi_pba_hi[4];
    uint8_t peer_udp_multi_pba_count, peer_udp_mod_step, peer_udp_mod_rem;
    uint16_t own_udp_hashed_pools[TCP_POOL_ADDR_MAX];
    unsigned own_udp_hashed_pool_count;
    uint16_t peer_udp_hashed_pools[TCP_POOL_ADDR_MAX];
    unsigned peer_udp_hashed_pool_count;
    unsigned udp_candidate_count;
    op_socket udp_candidates[UDP_PUNCH_ARRAY_LIMIT];
    udp_blade_sample udp_sample;
    tcp_blade udp_pool_blades[TCP_POOL_ADDR_MAX];
    unsigned udp_pool_blade_count;
    int udp_pool_degraded;
    tcp_blade peer_udp_blades[TCP_POOL_ADDR_MAX];
    unsigned peer_udp_blade_count;
    uint64_t peer_udp_blades_at;
    unsigned peer_udp_rate;
    uint64_t peer_udp_learned_at;
    uint64_t udp_punch_ack_until;
    int udp_sub0_seen, udp_sub1_seen;
    unsigned udp_sub0_slot;
    op_addr udp_sub0_from;
    uint64_t udp_sub0_at;
    uint64_t udp_candidates_tx_at;
    uint16_t udp_birthday_seed, udp_birthday_step;
    uint64_t active_at;
    /* Endpoint text is canonical address text (no brackets, no %scope) in
     * whichever family it was learned, so an IPv6 peer no longer truncates into
     * a 16-byte IPv4 buffer. `ip`/`mapped_ip` name the active family; the
     * per-family arrays carry both, because a dual-stack negotiation publishes
     * both and the punch may still have to fall back from one to the other. */
    char peer[32], ip[OP_ADDR_TEXT], mapped_ip[OP_ADDR_TEXT], mode[16], probe[96];
    size_t probe_len;
    /* Peer endpoints and our own mapping observations, by family (SPEC). */
    char peer_text[OP_FAM_COUNT][OP_ADDR_TEXT], mapped_text[OP_FAM_COUNT][OP_ADDR_TEXT];
    uint16_t remote_ports[OP_FAM_COUNT], mapped_ports[OP_FAM_COUNT];
    /* 1 when the peer gave us a usable endpoint of that family. */
    int peer_ready[OP_FAM_COUNT];
    nat_probe probes[OP_FAM_COUNT];
    int family, ipv4_only, attempted_ipv6;
    uint16_t local_port, mapped_port, remote_port;
    /* The remote endpoint actually punched toward, with its family. Rebuilt
     * from peer_text/remote_ports whenever the family is chosen, so connect,
     * accept comparison and the QUIC context all agree on one tuple. */
    op_addr peer_addr;
    op_buffer rx, tx, alternate_rx;
    opq *quic;
    /* One encrypted session per tunnel.  The initiator creates the session and
     * its secret; the responder installs both from the gateway push. */
    uint64_t session;
    uint8_t secret[FP_SESSION_SECRET];
    int has_secret, keyed, key_acked, relay_wait, session_owner;
    int lan, lan_cross_subnet, lan_rev_dial;
    char lan_local_ip[OP_ADDR_TEXT];
    fp_crypto crypto;
    /* Relay role: forward this tunnel's application frames to a paired tunnel. */
    int relay_link;
    /* One line per round: an inbound punch SYN whose port is not the advertised one is
     * the connect-back signal, and logging it once keeps the round readable. */
    int inbound_logged;
    int relay_ready;
    char relay_peer[32];
    int cert_sent, cert_checked;
} tunnel;
typedef struct {
    int used, local, udp, transport, tunnel_index, synced, socks, sdwan;
    op_socket fd;
    uint64_t id, retry, ready_at;
    char name[64], peer[32], destination[256], bind_ip[OP_ADDR_TEXT];
    char socks_user[256], socks_password[256];
    uint16_t port, dst_port;
    uint8_t relay_empty_streak, sdwan_tcp_fallback;
    int attempts, relay_wanted, relay_requested;
    int lan_tried, udp_direct_tried, udp_reverse6_retry, ipv4_retry;
    int no_relay;  /* operator disabled relay fallback for this rule */
    uint64_t relay_cooldown_until;

    /* Operator-chosen relay for this rule; empty means automatic. */
    char relay_node[32];
    /* Gateway-precomputed best relay candidate (0-RTT ticket used only after direct rounds). */
    char pre_relay[32];
    uint64_t link_deadline;
    /* Start of the current run of direct attempts for this rule; after a minute
     * without a tunnel the ladder pauses briefly instead of hammering. */
    uint64_t punch_since;
    /* Relays that already failed for this rule; the gateway is asked to skip
     * them so one unreachable candidate cannot pin the link forever. */
    struct {
        char node[32];
        uint64_t until;
    } relay_failed[4];
    int relay_failed_count;
    /* The peer's own local address, per family (SPEC: same-LAN detection
     * compares within a family). lanIP stays IPv4 as before; lanIP6 is only
     * filled when the peer reports one, so an old peer looks LAN-less exactly
     * as it did before. */
    char peer_lan[OP_ADDR_TEXT], peer_lan6[OP_ADDR_TEXT];
    uint32_t peer_observed_ipv4;
    int peer_lookup_state;
    uint64_t peer_lookup_deadline;
    /* The current attempt's session; relay offers create a fresh session. */
    uint64_t session;
    uint8_t secret[FP_SESSION_SECRET];
    int has_session;
    /* Consecutive failed tunnel rounds, and the instant the next one may start. A round
     * that fails used to be replaced immediately - about one new tunnel every two
     * seconds - which churned sockets, ports and the log without improving the odds.
     * The delay doubles per failure and is capped, so a hopeless pair settles down while
     * a transient one still retries quickly. */
    unsigned fail_rounds;
    /* Only JSON-profile rules can be replaced by a managed update. Retain
     * configured names independently of gateway-driven runtime renames. */
    int profile_rule;
    char configured_peer[32], configured_relay[32];
} app;
typedef struct {
    int used, udp, connected, local_udp, app_index, tunnel_index, waiting, peer_closed;
    int read_eof, peer_eof, write_shutdown;
    op_socket fd;
    uint64_t id, activity, deadline;
    /* Endpoints carry their family: an overlay that reaches a v6 destination or
     * a v6 SOCKS client must not be flattened into an IPv4-only sockaddr. */
    op_addr source;
    op_buffer tx, early, socks_rx;
    int socks_state, socks_exit;
    op_socket socks_udp;
    uint64_t socks_parent;
    op_socks socks;
    op_addr socks_peer;
} overlay;
typedef struct {
    op_socket fd;
    uint64_t deadline;
    op_addr peer;
    op_buffer rx;
} pending;
/* A session secret received from the initiating peer before its tunnel is
 * usable.  Pending entries expire so a failed punch cannot leak state. */
typedef struct {
    int used, transport;
    uint64_t session, peer_id, tunnel_id, deadline;
    uint8_t secret[FP_SESSION_SECRET];
    char relay[32];
} pending_key;
/* Relay bookkeeping: two tunnels joined with the same session are spliced
 * together and forward each other's application frames verbatim. */
typedef struct {
    int used;
    uint64_t session, peer_a, peer_b, deadline;
    int ta, tb;
} relay_link;
struct fastp2p_client {
    char host[256], ca[4096], node[32];
    const char *ca_pem, *tls_host;
    char error[192], path[2048], hostname[256], device_id[33];
    int automatic_node;
    /* Name the gateway assigned last time: used as the local name while the login
     * stays automatic, so a profile without Node still compares names correctly. */
    char node_hint[32];
    uint16_t port, public_port, requested_public_port;
    int auto_port_mapping;
    fp_port_mapping *port_mapping;
    fp_mapped_ports mapped_listener;
    uint64_t port_mapping_wait_until;
    uint64_t token, node_id, reconnect_at, last_rx, heartbeat_at, heartbeat_sent;
    int64_t clock_delta;
    /* Local port a dialer keeps per peer, so the NAT mapping towards that peer
     * does not move between rounds. Keyed by peer because a pure responder has no
     * rule (app) to hold it. */
    struct {
        char peer[32];
        uint16_t port;
        unsigned rounds;
    } punch_ports[8];
    /* The path the ladder was measured on: the local source address of the control
     * connection and the address the gateway reports. Either changing means every
     * measurement taken so far describes a path this host is no longer on. */
    char path_local[OP_ADDR_TEXT], path_public[OP_ADDR_TEXT];
    uint64_t path_recheck_at, path_remeasure_at;
    int restart_remeasure;
    /* 1 when a pushed configuration replaced the TCP mapping servers: their
     * destinations have to be resolved, which the step loop does outside the callback. */
    int tcp_nat_reprepare;
    /* Resolving a witness list blocks (it is name resolution, not a socket operation), and
     * blocking inside this single-threaded loop starves the control channel: a gateway that
     * expects a heartbeat closes the connection, which is exactly what a reconnect loop
     * looks like from outside. The re-measurement therefore waits for a quiet moment after
     * the login every time it is requested. */
    uint64_t tcp_nat_reprepare_at;
    uint64_t sdwan_drop_at;
    fastp2p_state state;
    int running, stopping, in_callback, stepping, report_ok, login_ok, reconnect_attempt;
    /* When this client started: a disconnect line carries it so a session the gateway closed
     * can be placed on the same timeline as a stalled step. */
    uint64_t started_mono;
    /* The profile a pushed configuration is persisted into, and the binder that does it. Empty
     * means "nothing to persist": the built-in applier then takes the push in memory. */
    char config_path[4096];
    /* NAT classification is per family (DUALSTACK-SPEC). Index 0 holds
     * exactly the values the old single fields carried, so a v4-only run
     * reports and logs byte-identical numbers. */
    nat_discovery nat[OP_FAM_COUNT];
    /* Post-login inbound-filtering refinement; IPv4 only, because the console
     * reports NAT levels for IPv4 alone (IPv6 normally has no NAT to classify). */
    /* Optional public STUN servers, resolved at start (FP_STUN_MAX_SERVERS). */
    char stun_host[FP_STUN_MAX_SERVERS][254];
    uint16_t stun_port[FP_STUN_MAX_SERVERS];
    int stun_count;
    fp_tcp_resolver *udp_resolver;
    op_addr stun_resolved[FP_STUN_MAX_SERVERS];
    uint8_t stun_resolve_state[FP_STUN_MAX_SERVERS]; /* 0=pending, 1=ok, 2=failed */
    unsigned stun_resolve_pending;
    int stun_resolve_started;
    nat_stun stun;
    fp_tcp_level tcp_level;
    nat_filter udp_filter, tcp_filter;
    /* 1 once every family we decided to probe has finished (or timed out), so
     * the login goes out with a complete picture rather than half-way. */
    int nat_settled;
    fp_tcp_nat tcp_nat;
    tcp_blade tcp_blades[TCP_POOL_ADDR_MAX];
    unsigned tcp_blade_count;
    tcp_blade udp_blades[TCP_POOL_ADDR_MAX];
    unsigned udp_blade_count;
    uint16_t udp_prev_port;
    uint64_t udp_prev_at;
    uint64_t udp_prev_server_ms;
    uint16_t udp_alt_port;
    uint64_t udp_alt_at;
    char udp_alt_ip[OP_ADDR_TEXT];
    uint16_t udp_dq_port[DQ_QUEUE_MAX];
    uint64_t udp_dq_at[DQ_QUEUE_MAX];
    unsigned udp_dq_rate;
    int udp_dq_half;
    char udp_dq_ip[OP_ADDR_TEXT];
    uint16_t tcp_dq_port[DQ_QUEUE_MAX];
    uint64_t tcp_dq_at[DQ_QUEUE_MAX];
    unsigned tcp_dq_rate;
    int tcp_dq_half;
    char tcp_dq_ip[OP_ADDR_TEXT];
    uint64_t gw_v6_probe_dead_until;
    int udp_pool_probe_active;
    op_socket udp_pool_probe_fd;
    uint16_t udp_pool_probe_local_port;
    uint64_t udp_pool_probe_deadline;
    unsigned udp_pool_probe_count;
    op_addr udp_pool_probe_targets[FP_TCP_PROBE_MAX];
    uint8_t udp_pool_probe_tid[FP_TCP_PROBE_MAX][FP_STUN_NONCE];
    uint8_t udp_pool_probe_done[FP_TCP_PROBE_MAX];
    op_addr udp_pool_probe_mapped[FP_TCP_PROBE_MAX];
    unsigned udp_pool_witness_count;
    uint16_t udp_pool_witness_local_port;
    uint64_t udp_pool_witness_at;
    op_addr udp_pool_witnesses[FP_TCP_PROBE_MAX];
    op_addr udp_pool_witness_mapped[FP_TCP_PROBE_MAX];
    uint64_t last_tcp_telemetry_at, last_udp_telemetry_at;
    uint64_t ws_rtt_ns;
    struct {
        uint64_t peer_id;
        uint32_t ipv4;
        uint64_t seen_at;
        uint8_t port_half;
    } blade_affinity[BLADE_AFFINITY_SLOTS];
    unsigned udp_prev_self_pkts;
    unsigned tcp_prev_self_syns;
    unsigned udp_bg_rate;
    int udp_easy_escalated;
    int udp_dest_hashed;
    int udp_multi_pool_half_seq;
    int udp_multi_pool_seq;
    int udp_split_eim;
    unsigned udp_split_eim_pools;
    unsigned udp_easy_fail_streak;
    int tcp_cached_step;
    uint64_t tcp_cached_step_at;
    uint16_t tcp_cached_pba_lo, tcp_cached_pba_hi;
    char tcp_cached_pba_ip[OP_ADDR_TEXT];
    uint16_t tcp_pba_env_min, tcp_pba_env_max;
    unsigned tcp_pba_env_samples;
    int tcp_pba_env_wide;
    char tcp_pba_env_ip[OP_ADDR_TEXT];
    uint16_t tcp_pba_env_ring[32];
    unsigned tcp_pba_env_ring_count, tcp_pba_env_ring_pos;
    uint8_t own_init_ttl, own_e2e_hops, cgn_hop_calibrated, cgn_hop_dist, cgn_pub_transition_hop;
    uint8_t near_nat_hop_kind[8];
    uint16_t near_nat_rtt_samples[3], near_nat_rtt_min_ms;
    uint8_t near_nat_rtt_count, near_nat_rtt_pos, near_nat_active;
    op_socket near_nat_fd;
    uint64_t near_nat_probe_at, near_nat_deadline;
    uint64_t near_nat_sent_ns[8];
    uint8_t cgn_hint_blades;
    uint16_t cgn_hint_pba_size, cgn_hint_keepalive_s;
    unsigned tcp_preserve_seen, tcp_preserve_hits;
    int force_relay; /* FASTP2P_FORCE_RELAY diagnostic switch */
    int nat_override; /* FASTP2P_NAT_TYPE diagnostic switch, 0 = use the probe */
    /* Curl writes the detailed TLS reason here; the short error code alone
     * cannot say whether the handshake was refused, reset, or rejected. */
    char curl_error[CURL_ERROR_SIZE];
    /* Peer listeners share public_port across both transports and families. */
    op_socket listener[OP_FAM_COUNT], udp_listener[OP_FAM_COUNT];
    /* Public observations, one per family, in canonical text. Index 0 is what
     * the old `ip`/`local_ip` fields held; an unset entry is an empty string,
     * never a stale 0.0.0.0 that a later bind would trust. */
    char ip[OP_FAM_COUNT][OP_ADDR_TEXT], local_ip[OP_FAM_COUNT][OP_ADDR_TEXT];
    op_ipv4_if extra_lan_v4[4];
    unsigned extra_lan_v4_count;
    /* Local source address of the WSS control connection, with its family: the
     * old code copied CURLINFO_LOCAL_IP into a 16-byte IPv4 buffer, so a v6
     * connection silently kept "0.0.0.0" and every socket bound to the reported
     * source address went out the wrong interface. */
    op_addr control_local;
    /* Every address the gateway hostname resolved to. The control connection
     * uses `gateway` (the preferred one); probes and CURLOPT_RESOLVE use all. */
    op_addr gateway, gateway_addr[OP_FAM_COUNT];
    int gateway_families; /* bitmap: 1 = v4, 2 = v6 */
    /* Which family to offer first when both resolve, and how many attempts in a row
     * have failed: a route that completes the TCP handshake and then stays silent
     * never lets curl fall through, so the order has to move by itself. */
    /* Both families were resolved for this connection, which is what makes a
     * switch worth trying: the family bitmap above only describes reachability. */
    int gateway_dual;
    /* 1 while the TCP peer listener is closed so the probe can own the port, and when
     * that last happened: a probe that keeps failing must not close the listener on
     * every 30 s retry. */
    int tcp_relisten;
    uint64_t tcp_handoff_at;
    int gateway_prefer_v6;
    int gateway_family_mode;
    int gateway_fast_fallback;
    unsigned gateway_failures;
    int families_wanted;  /* what we publish: observed or configured intent */
    CURLM *multi;
    CURL *ws;
    struct curl_slist *resolve;
    curl_socket_t ws_socket;
    int ws_connected;
    uint64_t upgrade_stop_at;
    int gateway_tcp_probe_v2, gateway_tcp_probe_v3, gateway_tcp_probe_v4;
    size_t ws_remaining;
    op_buffer ws_rx, ws_tx;
    fastp2p_event_fn callback;
    fastp2p_config_handler config_handler;
    void *config_user;
    fastp2p_restart_handler restart_handler;
    void *restart_user;
    /* Descriptors held by every tunnel's TCP source-port array right now. */
    unsigned tcp_array_used;
    /* Connections accepted on the business port or on a punch listener since start:
     * the only evidence a client can gather about whether the path in front of it
     * returns anything at all. Zero after a full punch window means the cloud or
     * carrier never delivers inbound, so spraying there is pointless. */
    unsigned inbound_seen;
    int validate_only;
    void *user;
    fp_sdwan *sdwan;
    uint64_t sdwan_report_at;
    uint64_t sdwan_retry_at, sdwan_retry_delay;
    int sdwan_capable_cache; /* 0=unchecked, 1=supported, -1=unsupported */
    int sdwan_more;
    int tunnel_dirty_tx;
    int overlay_dirty_tx;
    tunnel tunnels[NT];
    app apps[NA];
    overlay overlays[NO];
    pending pending[NP];
    pending_key keys[NPK];
    relay_link relays[NRL];
};
static void connect_gateway(fastp2p_client *);
static int nat_level(const fastp2p_client *);
/* One reply of the mapping ladder. The probe reads its own socket unless it borrowed
 * the peer listener, in which case the listener loop hands the datagram in. */
static int nat_discovery_reply(fastp2p_client *, int, const uint8_t *, size_t,
                               const op_addr *, uint64_t);
static int nat_discovery_probe_second_ip(fastp2p_client *, int, uint64_t);
static int same_ip(const op_addr *, const op_addr *);
static int tcp_nat_level(const fastp2p_client *);
static int refresh_families(fastp2p_client *);
static void control_message(fastp2p_client *, uint16_t, uint16_t, const uint8_t *, size_t);
static void close_tunnel(fastp2p_client *, int, const char *);
static void tcp_array_close(fastp2p_client *, tunnel *);
static void tcp_spray_close(fastp2p_client *, tunnel *);
static int same_host(const op_addr *, const op_addr *);
static int peer_host_matches(const op_addr *, const op_addr *);
static uint64_t app_retry_delay(unsigned);
static void release_relay(fastp2p_client *, int);
static void bind_pending_key(fastp2p_client *, int);
static void relay_join(fastp2p_client *, int);
static void session_ready(fastp2p_client *, int);
static void probe_complete(fastp2p_client *, int);
static int tcp_punch_listen(fastp2p_client *, int);
static int udp_blade_sample_start(fastp2p_client *, tunnel *, uint64_t);
static int punch_realign_family(fastp2p_client *, int);
static void sdwan_reconcile(fastp2p_client *);
static uint16_t punch_port_get(fastp2p_client *, const char *);
static void punch_port_note(fastp2p_client *, const char *, uint16_t);
static void punch_port_forget(fastp2p_client *, const char *);
static void report_client(fastp2p_client *);
static int nat_filter_level(const nat_filter *filter, uint64_t now);
static int nat_level(const fastp2p_client *c);
static int addr_text_set(const char *text);
static int local_is_public(const char *text);
static void report_nat(fastp2p_client *);
static int nat_stun_input(fastp2p_client *, const uint8_t *, size_t, const op_addr *, uint64_t);
static int family_usable(const fastp2p_client *, const tunnel *, int);
/* Whether this host can still originate traffic of a family: used by the report so a
 * path that lost IPv6 stops publishing the address it had. */
static int local_family_routable(const op_addr *, int, char[OP_ADDR_TEXT]);
static void tick_nat(fastp2p_client *, uint64_t);
static void close_overlay(fastp2p_client *, int, int);
static void tunnel_message(fastp2p_client *, int, uint16_t, const uint8_t *, size_t);
static void socks_failure(fastp2p_client *, int, unsigned);
static void overlay_ack(fastp2p_client *, int, unsigned);
static void socks_udp_reply(fastp2p_client *, int, const uint8_t *, size_t);
static void socks_acknowledged(fastp2p_client *, int, json_object *);
static uint64_t mono(void) {
    return op_monotonic_ns();
}
static void client_sdwan_wakeup(void *user) {
    fastp2p_client *c = user;
    if (c && c->multi)
        (void)curl_multi_wakeup(c->multi);
}
static int fastp2p_env_enabled(const char *name, int default_val) {
    const char *v = getenv(name);
    if (!v || !*v)
        return default_val;
    if (!strcmp(v, "0") || !strcmp(v, "false") || !strcmp(v, "FALSE") ||
        !strcmp(v, "off") || !strcmp(v, "OFF") || !strcmp(v, "no") || !strcmp(v, "NO"))
        return 0;
    return 1;
}
static int ipv4_is_cgnat_host(uint32_t host_ip) {
    return (host_ip & 0xFFC00000u) == 0x64400000u;
}
static int cgnat_addr_v4(const op_addr *a) {
    if (!a || op_addr_family(a) != AF_INET)
        return 0;
    return ipv4_is_cgnat_host(ntohl(a->u.in.sin_addr.s_addr));
}
static uint8_t socket_default_ip_ttl(op_socket fd) {
    if (fd >= 0) {
        int ttl_val = 0;
        op_socklen tlen = (op_socklen)sizeof(ttl_val);
        if (!getsockopt(fd, IPPROTO_IP, IP_TTL, (char *)&ttl_val, &tlen) &&
            ttl_val >= 1 && ttl_val <= 255)
            return (uint8_t)ttl_val;
    }
#ifdef _WIN32
    return 128u;
#else
    return 64u;
#endif
}
static void record_observed_ttl_with_init(fastp2p_client *c, uint8_t sampled_init_ttl,
                                          op_socket fd, uint64_t obs_ttl) {
    if (!c || obs_ttl < 1u || obs_ttl > 255u)
        return;
    uint8_t init_ttl = sampled_init_ttl ? sampled_init_ttl : socket_default_ip_ttl(fd);
    if (init_ttl < (uint8_t)obs_ttl)
        init_ttl = obs_ttl <= 64u ? 64u : (obs_ttl <= 128u ? 128u : 255u);
    c->own_init_ttl = init_ttl;
    c->own_e2e_hops = (uint8_t)(init_ttl - (uint8_t)obs_ttl);
}
static void record_observed_udp_ttl(fastp2p_client *c, op_socket fd, uint64_t obs_ttl) {
    record_observed_ttl_with_init(c, 0, fd, obs_ttl);
}
static void close_cgn_sidecar(tunnel *t) {
    if (!t)
        return;
    if (t->cgn_quic) {
        opq_free(t->cgn_quic);
        t->cgn_quic = NULL;
    }
    if (t->cgn_udp_sidecar_fd >= 0) {
        op_close(t->cgn_udp_sidecar_fd);
        t->cgn_udp_sidecar_fd = -1;
    }
    if (t->cgn_sidecar_fd >= 0) {
        op_close(t->cgn_sidecar_fd);
    }
    t->cgn_sidecar_fd = -1;
    t->cgn_sidecar_state = 0;
    t->cgn_sidecar_due_at = 0;
    t->cgn_udp_next_tx_at = 0;
    op_buffer_clear(&t->cgn_sidecar_rx);
    op_buffer_clear(&t->cgn_sidecar_tx);
}
static uint64_t wall(void) {
    return op_wall_ns();
}
static uint64_t random_id(void) {
    uint64_t v = 0;
    while (!v)
        if (RAND_bytes((unsigned char *)&v, sizeof(v)) != 1)
            abort();
    return v;
}
static int valid_node(const char *s) {
    if (!s || strlen(s) < 8 || strlen(s) > 31)
        return 0;
    for (; *s; ++s)
        if (!((*s >= 'a' && *s <= 'z') || (*s >= 'A' && *s <= 'Z') || (*s >= '0' && *s <= '9') ||
              *s == '_' || *s == '-'))
            return 0;
    return 1;
}
/* Families bitmap helpers (SPEC). `nat` is IPv4-only in the old sense; the
 * per-family helpers below are what makes a v6 measurement possible without
 * changing any v4 number. */
static int family_bit(int index) { return index == OP_FAM_V4 ? FAM_V4 : FAM_V6; }
static int family_index(unsigned bit) { return bit == FAM_V6 ? OP_FAM_V6 : OP_FAM_V4; }
/* The one required family: IPv4 whenever it is available (the historical path),
 * otherwise IPv6. A v4-only run therefore treats IPv4 exactly as before and a
 * v6-only gateway still has one family whose failure is fatal rather than
 * advisory. */
static int primary_family(const fastp2p_client *c) {
    return family_index((c->families_wanted & FAM_V4) ? FAM_V4 : FAM_V6);
}
/* 1 when this client intends to probe/publish `index` (SPEC). The default is
 * IPv4-only, so a dual-stack hostname does not silently add v6 latency to a
 * previously working v4 link. */
static int family_wanted(const fastp2p_client *c, int index) {
    return (c->families_wanted & family_bit(index)) ? 1 : 0;
}
/* 1 when `text` is a canonical literal of exactly family `index`. Empty or
 * unparseable text is never present, so an old peer never appears v6-capable. */
static int address_of_family(const char *text, int index) {
    op_addr scratch;
    return text && *text && !op_addr_from_text(&scratch, text, 0) &&
           op_family_index(op_addr_family(&scratch)) == index;
}
/* Writes canonical text for `index`, or clears the slot when there is nothing
 * of that family to say. Keeping a slot empty rather than 0.0.0.0 is what stops
 * a later bind from going out with a bogus source address. */
static void address_text_out(char out[OP_ADDR_TEXT], const char *text, int index) {
    if (!address_of_family(text, index)) {
        out[0] = 0;
        return;
    }
    snprintf(out, OP_ADDR_TEXT, "%s", text);
}
/* Copy bounded endpoint text between fields that may live in the same object;
 * memmove makes the source/destination overlap a non-issue. */
static void address_copy(char out[OP_ADDR_TEXT], const char *text) {
    if (!text) {
        out[0] = 0;
        return;
    }
    size_t length = strlen(text);
    if (length >= OP_ADDR_TEXT)
        length = OP_ADDR_TEXT - 1;
    if (length)
        memmove(out, text, length);
    out[length] = 0;
}
/* A gateway host is either a name we may look up, or a literal address of
 * either family. Colons belong to IPv6 literals, so a host holding one is only
 * accepted when it really parses as one (SPEC). The old check rejected every
 * colon, which made "::1" and "2001:db8::1" unusable as ServerHost. */
static int valid_gateway_host(const char *host) {
    int colons = 0;
    for (const char *p = host; *p; ++p) {
        unsigned char c = (unsigned char)*p;
        if (c == ':') {
            ++colons;
            continue;
        }
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
              c == '.' || c == '-' || c == '_'))
            return 0;
    }
    if (!colons)
        return 1;
    /* Only an IPv6 literal may carry colons, and it must be complete: no
     * brackets (URL syntax, not address text) and no embedded scope. */
    op_addr scratch;
    if (strchr(host, '[') || strchr(host, '%'))
        return 0;
    return op_addr_from_text(&scratch, host, 0) == 0 && op_addr_family(&scratch) == AF_INET6;
}
static uint32_t observed_ipv4(const op_addr *address) {
    if (op_addr_family(address) != AF_INET || !op_addr_routable(address))
        return 0;
    return ntohl(address->u.in.sin_addr.s_addr);
}
static uint32_t public_ipv4(const op_addr *address) {
    uint32_t ip = observed_ipv4(address);
    /* Shared carrier space can also be observed by a privately hosted gateway. */
    return (ip & 0xffc00000u) == 0x64400000u ? 0 : ip;
}

enum { LAN_NONE = 0, LAN_SAME_SUBNET = 1, LAN_CROSS_SUBNET = 2 };

static void ipv4_to_text(uint32_t ip, char out[OP_ADDR_TEXT]) {
    snprintf(out, OP_ADDR_TEXT, "%u.%u.%u.%u", (unsigned)(ip >> 24), (unsigned)((ip >> 16) & 255u),
             (unsigned)((ip >> 8) & 255u), (unsigned)(ip & 255u));
}

static void lan_if_merge(op_ipv4_if *list, unsigned *count, unsigned cap, uint32_t addr,
                         uint32_t mask) {
    if (!addr)
        return;
    if (!mask || mask == 0xFFFFFFFFu)
        mask = 0xFFFFFF00u;
    for (unsigned i = 0; i < *count; ++i) {
        if (list[i].addr == addr) {
            list[i].mask = mask;
            return;
        }
    }
    if (*count < cap) {
        list[*count].addr = addr;
        list[*count].mask = mask;
        ++(*count);
    }
}

static unsigned lan_collect_local_ipv4s(const fastp2p_client *c, op_ipv4_if *out, unsigned max) {
    if (!c)
        return 0;
    op_ipv4_if scratch[OP_LOCAL_IPV4_MAX];
    unsigned count = 0;
    op_addr primary;
    if (address_of_family(c->local_ip[OP_FAM_V4], OP_FAM_V4) &&
        !op_addr_from_text(&primary, c->local_ip[OP_FAM_V4], 0) && op_addr_private(&primary))
        lan_if_merge(scratch, &count, OP_LOCAL_IPV4_MAX, ntohl(primary.u.in.sin_addr.s_addr),
                     0xFFFFFF00u);
    for (unsigned i = 0; i < c->extra_lan_v4_count && i < 4u; ++i) {
        op_addr extra = {0};
        extra.u.in.sin_family = AF_INET;
        extra.u.in.sin_addr.s_addr = htonl(c->extra_lan_v4[i].addr);
        extra.len = (op_socklen)sizeof(extra.u.in);
        if (op_addr_private(&extra))
            lan_if_merge(scratch, &count, OP_LOCAL_IPV4_MAX, c->extra_lan_v4[i].addr,
                         c->extra_lan_v4[i].mask);
    }
    if (c->running) {
        op_ipv4_if os_ifs[OP_LOCAL_IPV4_MAX];
        unsigned os_n = op_local_private_ipv4s(os_ifs, OP_LOCAL_IPV4_MAX);
        for (unsigned i = 0; i < os_n; ++i)
            lan_if_merge(scratch, &count, OP_LOCAL_IPV4_MAX, os_ifs[i].addr, os_ifs[i].mask);
    }
    if (out && max) {
        unsigned copy_n = count < max ? count : max;
        memcpy(out, scratch, copy_n * sizeof(scratch[0]));
    }
    return count;
}

static const char *primary_lan_ipv4(const fastp2p_client *c, char buf[OP_ADDR_TEXT]) {
    op_addr primary;
    if (address_of_family(c->local_ip[OP_FAM_V4], OP_FAM_V4) &&
        !op_addr_from_text(&primary, c->local_ip[OP_FAM_V4], 0) && op_addr_private(&primary))
        return c->local_ip[OP_FAM_V4];
    op_ipv4_if first;
    if (lan_collect_local_ipv4s(c, &first, 1) > 0) {
        ipv4_to_text(first.addr, buf);
        return buf;
    }
    return c->local_ip[OP_FAM_V4];
}

static int lan_select_local_ipv4(const fastp2p_client *c, const char *peer_lan_text,
                                 char best_local[OP_ADDR_TEXT], int *same_subnet_out) {
    if (same_subnet_out)
        *same_subnet_out = 0;
    if (best_local)
        best_local[0] = 0;
    op_ipv4_if ifs[OP_LOCAL_IPV4_MAX];
    unsigned n = lan_collect_local_ipv4s(c, ifs, OP_LOCAL_IPV4_MAX);
    if (best_local) {
        if (n > 0)
            ipv4_to_text(ifs[0].addr, best_local);
        else
            address_copy(best_local, c->local_ip[OP_FAM_V4]);
    }
    op_addr peer;
    if (peer_lan_text && *peer_lan_text && address_of_family(peer_lan_text, OP_FAM_V4) &&
        !op_addr_from_text(&peer, peer_lan_text, 0) && op_addr_private(&peer)) {
        uint32_t peer_ip = ntohl(peer.u.in.sin_addr.s_addr);
        for (unsigned i = 0; i < n; ++i) {
            if ((ifs[i].addr & ifs[i].mask) == (peer_ip & ifs[i].mask)) {
                if (best_local)
                    ipv4_to_text(ifs[i].addr, best_local);
                if (same_subnet_out)
                    *same_subnet_out = 1;
                return 1;
            }
        }
    }
    return n > 0 ? 1 : 0;
}

static int lan_resolve_peer_ipv4(const fastp2p_client *c, json_object *j,
                                 char peer_out[OP_ADDR_TEXT], char local_out[OP_ADDR_TEXT],
                                 int *same_subnet_out) {
    if (peer_out)
        peer_out[0] = 0;
    if (local_out)
        local_out[0] = 0;
    if (same_subnet_out)
        *same_subnet_out = 0;
    const char *candidates[1 + OP_LOCAL_IPV4_MAX];
    unsigned cand_count = 0;
    const char *primary = op_string(j, "fromIPLan");
    if (primary && *primary && address_of_family(primary, OP_FAM_V4))
        candidates[cand_count++] = primary;
    json_object *list = op_get(j, "fromIPLanList");
    if (list && json_object_is_type(list, json_type_array)) {
        size_t len = json_object_array_length(list);
        for (size_t i = 0; i < len && cand_count < 1 + OP_LOCAL_IPV4_MAX; ++i) {
            json_object *item = json_object_array_get_idx(list, i);
            if (!json_object_is_type(item, json_type_string))
                continue;
            const char *s = json_object_get_string(item);
            op_addr check;
            if (!s || !*s || !address_of_family(s, OP_FAM_V4) ||
                op_addr_from_text(&check, s, 0) || !op_addr_private(&check))
                continue;
            int dup = 0;
            for (unsigned k = 0; k < cand_count; ++k)
                if (!strcmp(candidates[k], s)) {
                    dup = 1;
                    break;
                }
            if (!dup)
                candidates[cand_count++] = s;
        }
    }
    for (unsigned i = 0; i < cand_count; ++i) {
        int same_sub = 0;
        char chosen_local[OP_ADDR_TEXT] = "";
        lan_select_local_ipv4(c, candidates[i], chosen_local, &same_sub);
        if (same_sub) {
            if (peer_out)
                address_copy(peer_out, candidates[i]);
            if (local_out)
                address_copy(local_out, chosen_local);
            if (same_subnet_out)
                *same_subnet_out = 1;
            return 1;
        }
    }
    if (cand_count > 0) {
        if (peer_out)
            address_copy(peer_out, candidates[0]);
        lan_select_local_ipv4(c, candidates[0], local_out, same_subnet_out);
        return 1;
    }
    return 0;
}

/* Different egress IPv4 observations, including shared carrier addresses,
 * rule out a LAN attempt between sites. A private gateway or an IPv6-only
 * peer can lack a comparable observation.
 * Under the same public IPv4, check all local private interfaces for a matching
 * subnet first (e.g. a router whose WAN is 192.168.1.3 and br-lan is 192.168.100.1),
 * and also allow a fast cross-subnet LAN probe when both peers share a public IP. */
static int lan_punch_possible(const fastp2p_client *c, const app *a) {
    op_addr local_observed;
    uint32_t local_ip = 0, local_pub_v4 = 0;
    if (!op_addr_from_text(&local_observed, c->ip[OP_FAM_V4], 0)) {
        local_ip = observed_ipv4(&local_observed);
        local_pub_v4 = public_ipv4(&local_observed);
    }
    if (!local_ip && !c->ip[OP_FAM_V4][0]) {
        if (c->nat[OP_FAM_V4].observed.len &&
            op_addr_family(&c->nat[OP_FAM_V4].observed) == AF_INET) {
            local_ip = observed_ipv4(&c->nat[OP_FAM_V4].observed);
            local_pub_v4 = public_ipv4(&c->nat[OP_FAM_V4].observed);
        } else if (c->stun.mapped_seen && op_addr_family(&c->stun.mapped) == AF_INET) {
            local_ip = observed_ipv4(&c->stun.mapped);
            local_pub_v4 = public_ipv4(&c->stun.mapped);
        } else if (c->tcp_blade_count > 0 &&
                   op_addr_family(&c->tcp_blades[0].addr) == AF_INET) {
            local_ip = observed_ipv4(&c->tcp_blades[0].addr);
            local_pub_v4 = public_ipv4(&c->tcp_blades[0].addr);
        }
    }
    if (local_ip && a->peer_observed_ipv4 && local_ip != a->peer_observed_ipv4)
        return LAN_NONE;
    if (address_of_family(a->peer_lan, OP_FAM_V4)) {
        op_addr peer4;
        if (!op_addr_from_text(&peer4, a->peer_lan, 0) && op_addr_private(&peer4)) {
            uint32_t peer_v4 = ntohl(peer4.u.in.sin_addr.s_addr);
            op_ipv4_if ifs[OP_LOCAL_IPV4_MAX];
            unsigned n_if = lan_collect_local_ipv4s(c, ifs, OP_LOCAL_IPV4_MAX);
            int identical_non_loopback = 0;
            for (unsigned k = 0; k < n_if; ++k)
                if (ifs[k].addr == peer_v4 && (peer_v4 >> 24) != 127u)
                    identical_non_loopback = 1;
            if (!identical_non_loopback) {
                int same_sub = 0;
                lan_select_local_ipv4(c, a->peer_lan, NULL, &same_sub);
                if (same_sub)
                    return LAN_SAME_SUBNET;
            }
        }
    }
    if (address_of_family(a->peer_lan6, OP_FAM_V6) &&
        address_of_family(c->local_ip[OP_FAM_V6], OP_FAM_V6)) {
        op_addr peer6, local6;
        if (!op_addr_from_text(&peer6, a->peer_lan6, 0) &&
            !op_addr_from_text(&local6, c->local_ip[OP_FAM_V6], 0) &&
            op_addr_private(&peer6) && op_addr_private(&local6))
            return LAN_SAME_SUBNET;
    }
    if (local_pub_v4 && a->peer_observed_ipv4 == local_pub_v4 &&
        address_of_family(a->peer_lan, OP_FAM_V4)) {
        op_addr peer4;
        if (!op_addr_from_text(&peer4, a->peer_lan, 0) && op_addr_private(&peer4) &&
            lan_collect_local_ipv4s(c, NULL, 0) > 0)
            return LAN_CROSS_SUBNET;
    }
    return LAN_NONE;
}
/* A peer this host can reach without a NAT in between: loopback or a private
 * address. Such a peer dials our listener, which is the opposite of what a
 * carrier-NAT peer needs, so the two cases must not share one strategy. */
static int peer_is_local(const op_addr *a) {
    if (!a || !a->len)
        return 0;
    if (op_addr_private(a))
        return 1;
    op_addr x = *a;
    op_addr_normalize(&x);
    if (x.u.sa.sa_family == AF_INET)
        return (ntohl(x.u.in.sin_addr.s_addr) >> 24) == 127;
    if (x.u.sa.sa_family == AF_INET6) {
        const uint8_t *b = x.u.in6.sin6_addr.s6_addr;
        for (int i = 0; i < 15; ++i)
            if (b[i])
                return 0;
        return b[15] == 1;
    }
    return 0;
}/* A peer may publish an address that is actually ours: both nodes can egress the
 * same carrier NAT, or the peer's probe can leave through our line. Dialling it
 * only reaches our own NAT, which has no hairpin, so fall back to the address the
 * gateway observed for that peer. */
static const char *punch_peer_text(const fastp2p_client *c, const char *peer, const char *text,
                                   char *out, size_t length) {
    if (!text || !*text || !c->ip[OP_FAM_V4][0] || strcmp(text, c->ip[OP_FAM_V4]))
        return text;
    for (int i = 0; i < NA; ++i) {
        const app *a = &c->apps[i];
        if (!a->used || !a->peer_observed_ipv4 || (peer && strcmp(a->peer, peer)))
            continue;
        uint32_t ip = a->peer_observed_ipv4;
        snprintf(out, length, "%u.%u.%u.%u", (unsigned)(ip >> 24), (unsigned)((ip >> 16) & 255),
                 (unsigned)((ip >> 8) & 255), (unsigned)(ip & 255));
        return out;
    }
    return text;
}
static size_t node_base(char out[32], const char *hostname) {
    size_t used = 0;
    for (const unsigned char *p = (const unsigned char *)hostname; *p && used < 31; ++p) {
        unsigned value = *p;
        out[used++] = ((value >= 'a' && value <= 'z') || (value >= 'A' && value <= 'Z') ||
                       (value >= '0' && value <= '9') || value == '_' || value == '-') ? (char)value : '-';
    }
    if (!used) {
        memcpy(out, "node", 4);
        used = 4;
    }
    out[used] = 0;
    return used;
}
static void automatic_candidate(fastp2p_client *c) {
    if (c->node_hint[0]) {
        /* The gateway told us which name it assigns to this device; use it instead of
         * the hostname-derived one. The login is still automatic, so the gateway never
         * sees a manual claim (and never answers 409 over a stale session). */
        snprintf(c->node, sizeof(c->node), "%s", c->node_hint);
        c->node_id = op_node_id(c->node);
        return;
    }
    size_t used = node_base(c->node, c->hostname), i = 0;
    while (used < 8) {
        unsigned char digit = (unsigned char)c->device_id[i++];
        c->node[used++] = (char)('0' + (digit >= 'a' ? digit - 'a' + 10 : digit - '0') % 10);
    }
    c->node[used] = 0;
    c->node_id = op_node_id(c->node);
}
int fp_client_set_node_hint(fastp2p_client *c, const char *hint) {
    if (!c || !c->automatic_node || c->running || c->in_callback || !hint)
        return FASTP2P_EINVAL;
    if (strlen(hint) < 8 || strlen(hint) >= sizeof(c->node_hint))
        return FASTP2P_EINVAL;
    for (const char *p = hint; *p; ++p)
        if (!((*p >= 'a' && *p <= 'z') || (*p >= 'A' && *p <= 'Z') || (*p >= '0' && *p <= '9') ||
              *p == '_' || *p == '-'))
            return FASTP2P_EINVAL;
    memcpy(c->node_hint, hint, strlen(hint) + 1);
    automatic_candidate(c);
    return FASTP2P_OK;
}
int fastp2p_client_set_identity(fastp2p_client *c, const char *identity) {
    if (!c || !c->automatic_node || c->running || c->in_callback || !identity || strlen(identity) != 32)
        return FASTP2P_EINVAL;
    for (const char *p = identity; *p; ++p)
        if (!((*p >= '0' && *p <= '9') || (*p >= 'a' && *p <= 'f')))
            return FASTP2P_EINVAL;
    memcpy(c->device_id, identity, 33);
    automatic_candidate(c);
    return FASTP2P_OK;
}
const char *fastp2p_client_device_id(const fastp2p_client *c) {
    return c ? c->device_id : "";
}
const char *fastp2p_client_node(const fastp2p_client *c) {
    return c ? c->node : "";
}
static int copy_string(char *dst, size_t cap, const char *src) {
    if (!src || strlen(src) >= cap)
        return -1;
    memcpy(dst, src, strlen(src) + 1);
    return 0;
}
static void emit(fastp2p_client *c, fastp2p_event_type type, uint64_t id, int code, const char *message) {
    if (type == FASTP2P_EVENT_ERROR)
        snprintf(c->error, sizeof(c->error), "%s", message);
    if (c->callback) {
        fastp2p_event e = {sizeof(e), type, c->state, id, code, message};
        c->in_callback = 1;
        c->callback(c, &e, c->user);
        c->in_callback = 0;
    }
}
void fp_client_event(fastp2p_client *c, const char *message) {
    if (c && message)
        emit(c, FASTP2P_EVENT_TUNNEL, 0, 0, message);
}
static void set_state(fastp2p_client *c, fastp2p_state s, const char *msg) {
    if (c->state != s) {
        c->state = s;
        emit(c, FASTP2P_EVENT_STATE, 0, 0, msg);
    }
}
/* Resolve a host to **every** family it has. `want` is a FAM_* bitmap. Returns
 * the bitmap of families actually resolved; out/per_family carry the answers.
 *
 * Each family is asked for explicitly instead of issuing one AF_UNSPEC query:
 * resolvers and NSS paths that answer A but drop AAAA for a combined request
 * are common enough that a single query silently made a v6-capable host look
 * IPv4-only, which in turn disabled its v6 listeners and probes. */
static int resolve_any_families(const char *host, uint16_t port, int want, op_addr *out,
                                op_addr per_family[OP_FAM_COUNT]) {
    (void)want;
    int found = 0;
    op_addr collected[OP_FAM_COUNT];
    memset(collected, 0, sizeof(collected));
    for (int family = 0; family < OP_FAM_COUNT; ++family) {
        struct addrinfo hints = {0}, *res = NULL;
        hints.ai_family = op_index_family(family);
        hints.ai_socktype = SOCK_STREAM;
        if (getaddrinfo(host, NULL, &hints, &res))
            continue;
        for (struct addrinfo *p = res; p; p = p->ai_next) {
            if (!p->ai_addr || p->ai_addrlen < sizeof(struct sockaddr))
                continue;
            if (p->ai_family != op_index_family(family))
                continue;
            op_addr a;
            memset(&a, 0, sizeof(a));
            a.len = (op_socklen)p->ai_addrlen;
            if (a.len > (op_socklen)sizeof(a.u.storage))
                a.len = (op_socklen)sizeof(a.u.storage);
            memcpy(&a.u.storage, p->ai_addr, a.len);
            op_addr_normalize(&a); /* a v4-mapped answer is one peer, in one family */
            if (op_family_index(op_addr_family(&a)) != family)
                continue;
            op_addr_set_port(&a, port);
            collected[family] = a;
            found |= family_bit(family);
            break;
        }
        freeaddrinfo(res);
    }
    if (!found)
        return 0;
    /* The preferred answer keeps the historical default: the old code asked for
     * AF_INET only, so a v4 answer wins unless there is nothing else. That leaves
     * a v4-capable gateway reachable exactly as before while letting a v6-only
     * host resolve at all. */
    int preferred = collected[OP_FAM_V4].len ? OP_FAM_V4 : OP_FAM_V6;
    if (out)
        op_addr_copy(out, &collected[preferred]);
    if (per_family)
        memcpy(per_family, collected, sizeof(collected));
    return found;
}
static int resolve_any(const char *host, uint16_t port, op_addr *out) {
    return resolve_any_families(host, port, 0, out, NULL) ? 0 : -1;
}
/* Bind an endpoint of the family the literal implies. A v4 literal binds the
 * IPv4 any address, a v6 literal the IPv6 one, and an empty one keeps the
 * historical IPv4 any-address default, so behaviour is unchanged unless the
 * caller actually hands over an IPv6 text. */
enum { BIND_DEFAULT, BIND_REUSE_PORT, BIND_PEER_LISTENER };
static op_socket socket_bound_addr(int udp, const op_addr *a, uint16_t port, int reuse) {
    op_addr bind_to;
    memset(&bind_to, 0, sizeof(bind_to));
    if (!a || !a->len) {
        if (op_addr_from_text(&bind_to, "0.0.0.0", port))
            return -1;
        a = &bind_to;
    }
    bind_to = *a;
    op_addr_set_port(&bind_to, port);
    op_socket fd = op_socket_open(op_addr_family(&bind_to), (udp ? SOCK_DGRAM : SOCK_STREAM), 0);
    if (fd < 0)
        return -1;
    int one = 1;
    /* An explicit v6 endpoint must not reserve the same port in the IPv4 space:
     * a dual-stack run binds one listener per family on the same port, and the
     * Linux default (bindv6only=0) would make the v6 socket fail the v4 bind. */
    if (op_addr_family(&bind_to) == AF_INET6)
        op_setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof(one));
    /* The peer listener must have this port to itself. On POSIX, REUSEADDR
     * alone still allows restart when previous connections are in TIME_WAIT. */
#ifdef _WIN32
    int listener_option = SO_EXCLUSIVEADDRUSE;
#else
    int listener_option = udp ? 0 : SO_REUSEADDR;
#endif
    if ((reuse == BIND_REUSE_PORT && op_reuse_socket(fd)) ||
        (reuse == BIND_PEER_LISTENER && listener_option &&
         op_setsockopt(fd, SOL_SOCKET, listener_option, &one, sizeof(one)))) {
        op_close(fd);
        return -1;
    }
    if (op_bind(fd, &bind_to.u.sa, bind_to.len)) {
        int error = errno;
        op_close(fd);
        errno = error;
        return -1;
    }
    if (!udp) {
        op_setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
        op_setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &one, sizeof(one));
    } else if (fastp2p_env_enabled("FASTP2P_UDP_BUF_4M", 1)) {
        static const int buf_sizes[] = {4 * 1024 * 1024, 2 * 1024 * 1024, 1024 * 1024};
        for (size_t bi = 0; bi < sizeof(buf_sizes) / sizeof(buf_sizes[0]); ++bi) {
            if (!op_setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &buf_sizes[bi], sizeof(buf_sizes[bi])))
                break;
        }
        for (size_t bi = 0; bi < sizeof(buf_sizes) / sizeof(buf_sizes[0]); ++bi) {
            if (!op_setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &buf_sizes[bi], sizeof(buf_sizes[bi])))
                break;
        }
    }
    return fd;
}
static op_socket socket_bound(int udp, const char *ip, uint16_t port, int reuse) {
    op_addr a;
    memset(&a, 0, sizeof(a));
    if (ip && *ip && op_addr_from_text(&a, ip, port))
        return -1;
    return socket_bound_addr(udp, a.len ? &a : NULL, port, reuse);
}
static uint16_t socket_port(op_socket fd) {
    op_addr a;
    return op_addr_socketname(fd, &a) ? 0 : op_addr_port(&a);
}
/* One line per accepted inbound connection, throttled: it is the only evidence a
 * client can collect about whether the path in front of it returns anything. */
static void note_inbound(fastp2p_client *c, const op_addr *peer, const char *where) {
    ++c->inbound_seen;
    if (c->inbound_seen > 10 && c->inbound_seen % 50 != 0)
        return;
    char note[208], text[OP_ADDR_TEXT];
    op_addr_text(peer, text, sizeof(text));
    snprintf(note, sizeof(note), "%s accepted a connection from %s:%u (inbound total %u)", where,
             text, (unsigned)op_addr_port(peer), c->inbound_seen);
    emit(c, FASTP2P_EVENT_TUNNEL, 0, 0, note);
}
static void close_peer_listeners(op_socket listeners[OP_FAM_COUNT]) {
    for (int family = 0; family < OP_FAM_COUNT; ++family) {
        if (listeners[family] >= 0)
            op_close(listeners[family]);
        listeners[family] = -1;
    }
}

static int bind_peer_listeners(fastp2p_client *c, uint16_t port, int udp) {
    op_socket *listeners = udp ? c->udp_listener : c->listener;
    for (int family = 0; family < OP_FAM_COUNT; ++family) {
        /* The peer listener is about the data plane, not the control connection: a host
         * whose gateway is only reachable over IPv6 still has peers arriving over
         * IPv4; skipping that listener made the IPv4 callback fail and the TCP
         * verdict read port-restricted. IPv4 is always attempted, IPv6 only when
         * the family is usable. */
        if (family == OP_FAM_V6 && !family_wanted(c, OP_FAM_V6))
            continue;
        listeners[family] = socket_bound(udp, family == OP_FAM_V4 ? NULL : "::",
                                         port, BIND_PEER_LISTENER);
        if (listeners[family] < 0 || (!udp && op_listen(listeners[family], 32))) {
            int error = errno;
            close_peer_listeners(listeners);
            return error;
        }
    }
    return 0;
}

static int has_udp_listener(const fastp2p_client *c) {
    return c->udp_listener[OP_FAM_V4] >= 0 || c->udp_listener[OP_FAM_V6] >= 0;
}

static int start_peer_listeners(fastp2p_client *c) {
    c->public_port = c->requested_public_port;
    if (c->public_port) {
        int error = bind_peer_listeners(c, c->public_port, 0);
        if (!error) {
            if (bind_peer_listeners(c, c->public_port, 1))
                emit(c, FASTP2P_EVENT_TUNNEL, 0, 0, "Configured UDP peer port unavailable; using UDP punching");
            return 0;
        }
        if (error != EADDRINUSE && error != EACCES)
            return error;
        emit(c, FASTP2P_EVENT_TUNNEL, 0, 0, "Configured TCP peer port unavailable; choosing another port");
        c->public_port = 0;
    }
    const char *identity = c->device_id[0] ? c->device_id : c->node;
    unsigned first = (unsigned)(op_node_id(identity) % PEER_PORT_COUNT);
    for (unsigned offset = 0; offset < PEER_PORT_COUNT; ++offset) {
        uint16_t port = (uint16_t)(PEER_PORT_MIN + (first + offset) % PEER_PORT_COUNT);
        int error = bind_peer_listeners(c, port, 0);
        if (!error) {
            error = bind_peer_listeners(c, port, 1);
            if (!error) {
                c->public_port = port;
                return 0;
            }
            close_peer_listeners(c->listener);
        }
        if (error != EADDRINUSE && error != EACCES)
            return error;
    }
    return EADDRINUSE;
}
static int socket_family(op_socket fd) {
    op_addr a;
    return op_addr_socketname(fd, &a) ? -1 : op_family_index(op_addr_family(&a));
}
/* Source text to bind a family-specific socket on. A family whose control
 * connection was not that family (dual-stack host reached over IPv4) has no
 * learned v6 local address, so the v6 wildcard is used instead of silently
 * asking socket_bound for an IPv4 socket. The v4 default is unchanged. */
static const char *source_text(const fastp2p_client *c, int family) {
    if (family == OP_FAM_V6)
        return c->local_ip[OP_FAM_V6][0] ? c->local_ip[OP_FAM_V6] : "::";
    return c->local_ip[OP_FAM_V4];
}
static const char *tunnel_source_text(const fastp2p_client *c, const tunnel *t, int family) {
    if (t && t->lan && family == OP_FAM_V4)
        return "0.0.0.0";
    return source_text(c, family);
}
static int connect_ready(op_socket fd) {
    op_pollfd p = {.fd = fd, .events = POLLOUT};
    int polled = op_poll(&p, 1, 0);
    if (polled <= 0)
        return polled;
    int error = 0;
    op_socklen n = sizeof(error);
    if (op_getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &n) || error) {
        errno = error ? error : ECONNRESET;
        return -1;
    }
    /* A simultaneous-open socket reset in SYN_RECV can return POLLOUT|POLLHUP with
     * SO_ERROR == 0 on Linux; verify the socket is genuinely connected before adopting it. */
    if (p.revents & (POLLERR | POLLHUP)) {
        errno = ECONNRESET;
        return -1;
    }
    op_addr peer;
    if (op_addr_peername(fd, &peer)) {
        errno = ECONNRESET;
        return -1;
    }
    return 1;
}
static int flush(op_socket fd, op_buffer *b) {
    for (int i = 0; i < 32 && op_buffer_size(b); ++i) {
        op_ssize n =
            op_send(fd, b->data + b->offset, op_buffer_size(b), MSG_DONTWAIT | MSG_NOSIGNAL);
        if (n > 0)
            op_buffer_consume(b, (size_t)n);
        else if (n < 0 && errno == EINTR)
            continue;
        else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
            break;
        else
            return -1;
    }
    return 0;
}
static int read_socket(op_socket fd, op_buffer *b, size_t limit) {
    uint8_t data[16384];
    for (int i = 0; i < 16; ++i) {
        op_ssize n = op_recv(fd, data, sizeof(data), MSG_DONTWAIT);
        if (n > 0) {
            if (op_buffer_add(b, data, (size_t)n, limit))
                return -1;
        } else if (n == 0)
            return -1;
        else if (errno == EINTR)
            continue;
        else if (errno == EAGAIN || errno == EWOULDBLOCK)
            return 0;
        else
            return -1;
    }
    return 0;
}
static int ws_frame(fastp2p_client *c, uint16_t main, uint16_t sub, const void *data, size_t len) {
    if (!c->ws || !c->running)
        return -1;
    if (op_frame_add(&c->ws_tx, main, sub, data, len))
        return -1;
    return 0;
}
static int ws_json(fastp2p_client *c, uint16_t main, uint16_t sub, json_object *obj) {
    const char *s = obj ? json_object_to_json_string_ext(obj, JSON_C_TO_STRING_PLAIN) : "null";
    return ws_frame(c, main, sub, s, strlen(s));
}
static int push(fastp2p_client *c, const char *peer, uint16_t sub, json_object *obj) {
    op_buffer b = {0};
    uint8_t header[16];
    op_put64(header, c->node_id);
    op_put64(header + 8, op_node_id(peer));
    const char *s = obj ? json_object_to_json_string_ext(obj, JSON_C_TO_STRING_PLAIN) : "null";
    int rv = op_buffer_add(&b, header, 16, OP_FRAME_LIMIT) ||
             op_buffer_add(&b, s, strlen(s), OP_FRAME_LIMIT);
    if (!rv)
        rv = ws_frame(c, 3, sub, b.data, b.len);
    op_buffer_clear(&b);
    return rv;
}
static int tframe(tunnel *t, uint16_t sub, const void *data, size_t len) {
    return op_frame_add(&t->tx, 4, sub, data, len);
}
static int tseal(fastp2p_client *c, tunnel *t, uint16_t sub, const void *data, size_t len);
static int tjson_sealed(fastp2p_client *c, tunnel *t, uint16_t sub, json_object *obj) {
    const char *s = obj ? json_object_to_json_string_ext(obj, JSON_C_TO_STRING_PLAIN) : "null";
    return tseal(c, t, sub, s, strlen(s));
}
/* Mapping behaviour, reported to peers through the login query. 1 and 2 keep
 * their historical meaning so older peers still read the value correctly. */
enum { NAT_UNKNOWN = 314, NAT_CONE = 1, NAT_HARD_SYM = 2, NAT_EASY_SYM_INC = 3,
       NAT_EASY_SYM_DEC = 4 };
/* A symmetric NAT is the only case where a direct punch is hopeless between two
 * peers, so both the relay decision and the gateway's candidate filter use it. */
static uint64_t local_transport_nat(const fastp2p_client *c, int transport) {
    /* Index 0 is the old single value: a v4-only run reports and decides
     * exactly as before. */
    return transport == FASTP2P_TRANSPORT_TCP ? c->tcp_nat.family[OP_FAM_V4].type
                                              : (uint64_t)c->nat[OP_FAM_V4].type;
}
/* Built-in probe servers: every node measures its NAT the same way without any
 * per-machine configuration. Each is still overridable, and `[]` / "" disables the
 * corresponding probe for an operator who does not want it to leave the host.
 *
 * The UDP entry pairs a nearby server with the project's own: the filter verdict
 * needs an answer from a *different address*, so one unreachable probe would leave
 * the level unmeasured rather than merely slow. */
/* The project runs its own witness, and it is the only one a deployment can count on:
 * it answers STUN over both transports, and it answers a change-request from another
 * address, which is what the filter verdict needs. The rest of the list is built in rather
 * than pushed: a node has to be able to measure itself before (and without) any console. */
#define FP_DEFAULT_STUN_SERVERS_COUNT \
    (sizeof(FP_DEFAULT_STUN_SERVERS) / sizeof(FP_DEFAULT_STUN_SERVERS[0]))
/* Spacing between two witness lookups. One name per tick, and a lookup that took longer than
 * this widens the next gap, so the ladder's start-up cost never lands on the control channel. */
#define UDP_WITNESS_INTERVAL (200 * MS)
/* TCP filtering needs a callback probe server; the project's own host, dedicated
 * port. It answers a plain-text "mapped <ip> <port>" line, not STUN. */
#define FP_DEFAULT_TCP_NAT_PROBE "stun.fastp2p.top:3479"
/* The built-in witnesses for both ladders. The project's own server comes first in each list -
 * it answers STUN over both transports, answers a change-request from another address, and is
 * the one address we control - and the rest are public STUN servers kept in code so a node can
 * measure itself without a pushed list. A configuration still wins when it names witnesses
 * (network.UDPSTUNServers / network.TCPSTUNServers), so the list stays overridable; it is just
 * no longer something the gateway has to supply. */
static const char *const FP_DEFAULT_STUN_SERVERS[] = {
    "stun.fastp2p.top:3478",
    "stun.hitv.com:3478",
    "stun.miwifi.com:3478",
    "stun.bethesda.net:3478",
    "stun.vadacom.co.nz:3478",
    "stun.telnyx.com:3478",
    "stun.voip.aebc.com:3478",
    "stun.gmx.net:3478",
    "stun.t-online.de:3478",
    "stun.1-voip.com:3478",
    "stun.futurasp.es:3478",
};
/* The TCP mapping verdict compares destinations: the gateway's own probe ports are one address
 * and these witnesses are others, so a mapping that follows the destination is told apart from a
 * stable one even before anything is configured. */
static const char *const FP_DEFAULT_TCP_MAPPING_POOL[] = {
    "stun.fastp2p.top:3478",
    "stun.bethesda.net:3478",
    "stun.voipia.net:3478",
    "stun.freeswitch.org:3478",
    "stun.telnyx.com:3478",
    "stun.moonlight-stream.org:3478",
    "stun.sonetel.com:3478",
    "stun.dcalling.de:3478",
    "stun.vomessen.de:3478",
    "stun.framasoft.org:3478",
    "stun.wia.cz:3478",
};

/* Adopt new TCP mapping servers at runtime. Only the parse happens here: the
 * destinations have to be resolved, and the step loop does that on its next tick so a
 * pushed configuration never blocks the control channel. Returns FASTP2P_EINVAL for a
 * server list the parser refuses, in which case the running one is kept. */
int fp_client_tcp_nat_reconfigure(fastp2p_client *c, json_object *servers) {
    int rv = fp_client_tcp_nat_config(c, servers);
    if (!rv && c) {
        c->tcp_nat_reprepare = 1;
        c->tcp_nat_reprepare_at = mono() + TCP_REPREPARE_DELAY_MS * MS;
    }
    return rv;
}
int fp_client_tcp_nat_config(fastp2p_client *c, json_object *servers) {
    if (servers)
        return fp_tcp_nat_configure(&c->tcp_nat, servers) ? FASTP2P_EINVAL : FASTP2P_OK;
    /* No key at all falls back to the built-in witnesses. An empty array is an explicit
     * opt-out, so a hermetic deployment still gets no external traffic. */
    json_object *fallback = json_object_new_array();
    if (!fallback)
        return FASTP2P_EIO;
    for (unsigned i = 0; i < sizeof(FP_DEFAULT_TCP_MAPPING_POOL) / sizeof(FP_DEFAULT_TCP_MAPPING_POOL[0]); ++i)
        json_object_array_add(fallback, json_object_new_string(FP_DEFAULT_TCP_MAPPING_POOL[i]));
    int configured = fp_tcp_nat_configure(&c->tcp_nat, fallback);
    json_object_put(fallback);
    return configured ? FASTP2P_EINVAL : FASTP2P_OK;
}
/* Two cone NATs open their filters on the first packet either side sends, so the
 * first moments decide the outcome: send densely for half a second, then fall
 * back to a steady cadence that keeps the mapping alive for the rest of the
 * window. */
static uint64_t punch_interval(uint64_t elapsed) {
    return elapsed < 500 * MS ? 50 * MS : 200 * MS;
}
/* Each public round gets a fresh mapping and a new prediction window. */
/* Direct rounds before the relay is asked for. Four rounds cover roughly the first
 * minute of a moving carrier mapping, which is what a symmetric-to-symmetric pair needs
 * to find a predictable step; the ladder still backs off, and a pair that never answers
 * ends up on the relay either way. */
enum { PUBLIC_PUNCH_ROUNDS = 4 };
/* Ports to hit when the peer's mapping shifts with every destination.  Returns
 * the first port of the window; the caller walks the span in one direction.
 * Zero span means the peer has no predictable mapping, or the window would run
 * off the end of the port range, so only its observed port is worth a packet. */
static uint16_t sym_window_span(uint16_t observed, int up, uint16_t count) {
    if (!count)
        return 0;
    /* Stop at the end of the range instead of wrapping onto unrelated ports. */
    uint32_t room = up ? 65535u - (uint32_t)observed
                       : (observed > 1 ? (uint32_t)observed - 1 : 0);
    return (uint16_t)(room < count ? room : count);
}
static uint16_t sym_window_base(uint16_t observed, int up, uint16_t count) {
    if (!sym_window_span(observed, up, count))
        return observed;
    /* Both directions start next to the observed mapping: the caller walks up or
     * down from here, so the window always covers the ports closest to it. */
    return (uint16_t)(up ? observed + 1 : observed - 1);
}
/* Cap the window so a peer cannot make us send an unbounded burst. */
static uint16_t sym_window_cap(uint16_t requested) {
    return requested > SYM_WINDOW_MAX ? SYM_WINDOW_MAX : requested;
}
/* A hard-symmetric peer offers no direction to walk in, so it gets a window
 * centred on its observation and both edges are clamped to the port range.
 * The observed port itself stays out of the span: it is already punched
 * explicitly, and repeating it would spend two of the capped slots on one port. */
static int sym_split_window(uint16_t observed, uint16_t count, uint16_t *low, uint16_t *high) {
    if (count < 2 || !low || !high)
        return 0;
    uint32_t below = observed > 1 ? (uint32_t)observed - 1 : 0;
    uint32_t above = 65535u - (uint32_t)observed;
    uint32_t half = (uint32_t)count / 2;
    if (below > half)
        below = half;
    if (above > half)
        above = half;
    if (!below && !above)
        return 0;
    *low = (uint16_t)((uint32_t)observed - below);
    *high = (uint16_t)((uint32_t)observed + above);
    return 1;
}
/* Centred windows are wider than directional ones, because the same burst now
 * has to cover both sides of the observation. */
static uint16_t sym_window_hard_cap(uint16_t requested) {
    return requested > SYM_WINDOW_HARD ? SYM_WINDOW_HARD : requested;
}
/* Which window, if any, this mapping behaviour lets us offer a peer.
 * 0 = none: a cone or unclassified mapping is already reachable at the port it
 * published, so a window would only add traffic. 1 = directional: the step is
 * small, so walking away from the observation in the measured direction lands on
 * the next mapping. 2 = centred: the step is unpredictable, so cover both
 * sides and let the peer's allocator fall where it may. */
static int sym_window_kind(int nat_type) {
    if (nat_type == NAT_EASY_SYM_INC || nat_type == NAT_EASY_SYM_DEC)
        return 1;
    if (nat_type == NAT_HARD_SYM)
        return 2;
    return 0;
}
/* Require two close observations in each of two well-separated ranges, all
 * on the same external address. The replies can arrive in any order. */
static uint16_t udp_alternate_mapping(const nat_probe *p) {
    uint16_t base = p->udp_ports[0], low = UINT16_MAX, high = 0;
    int nearby = 0;
    if (!base)
        return 0;
    for (int i = 1; i < UDP_MAPPING_SAMPLES; ++i) {
        uint16_t port = p->udp_ports[i];
        int gap = abs((int)port - base);
        if (!port || p->udp_ips[i] != p->udp_ips[0])
            return 0;
        if (gap <= SYM_WINDOW_MAX) {
            if (port == base)
                return 0;
            ++nearby;
        } else if (gap >= 2 * SYM_WINDOW_HARD) {
            if (port < low)
                low = port;
            if (port > high)
                high = port;
        } else {
            return 0;
        }
    }
    return nearby == 1 && high > low && high - low <= SYM_WINDOW_MAX ? high : 0;
}
/* Multi-queue CGNATs that shift or split beyond a single linear Easy-Sym span
 * during initial STUN sampling should jump straight to birthday paradox on round 1. */
static int udp_probe_exceeds_easy_window(const nat_probe *p) {
    if (!p || !p->udp_ports[0])
        return 0;
    uint16_t base = p->udp_ports[0];
    for (int i = 1; i < UDP_MAPPING_SAMPLES; ++i) {
        uint16_t port = p->udp_ports[i];
        if (!port)
            continue;
        if (p->udp_ips[0] && p->udp_ips[i] && p->udp_ips[i] != p->udp_ips[0])
            return 1;
        unsigned diff = port >= base ? (unsigned)(port - base) : (unsigned)(base - port);
        if (port >= 1024u && base >= 1024u && diff < 64512u) {
            unsigned wrap = 64512u - diff;
            if (wrap < diff)
                diff = wrap;
        }
        if (diff > SYM_WINDOW_MAX)
            return 1;
    }
    return 0;
}
/* Read a peer's advertised window. Kept in one place because both the request
 * and the reply carry it, and an old peer sends neither. A window that cannot
 * describe at least two ports is dropped rather than half-honoured. */
static uint64_t calibrated_learned_at(const fastp2p_client *c, json_object *j, uint64_t now) {
    uint64_t age_ms = op_integer(j, "sampleAgeMs");
    if (age_ms > 5000ull)
        age_ms = 5000ull;
    uint64_t transit_ns = 0;
    if (op_get(j, "transitMs")) {
        uint64_t t_ms = op_integer(j, "transitMs");
        if (t_ms > 2000ull)
            t_ms = 2000ull;
        transit_ns = t_ms * MS;
    } else if (c && c->ws_rtt_ns > 0 && c->ws_rtt_ns <= 4 * NS) {
        transit_ns = c->ws_rtt_ns / 2u;
    }
    uint64_t total_back = age_ms * MS + transit_ns;
    if (!total_back)
        return now;
    return now > total_back ? now - total_back : 1u;
}
static void learn_sym_window_client(const fastp2p_client *c, tunnel *t, json_object *j) {
    uint64_t base = op_integer(j, "symBase"), count = op_integer(j, "symCount");
    uint64_t alt = op_integer(j, "symAltBase");
    uint64_t seq_alt = op_integer(j, "symSeqAlt");
    t->sym_alt_base = 0;
    t->sym_seq_alt = 0;
    t->sym_escalated = 0;
    t->sym_dual_seq = 0;
    t->peer_udp_seq_q_count = 0;
    memset(t->peer_udp_seq_q, 0, sizeof(t->peer_udp_seq_q));
    t->peer_udp_addr_only = 0;
    t->peer_udp_dest_hashed = 0;
    t->peer_udp_split_eim = 0;
    t->peer_udp_split_eim_count = 0;
    memset(t->peer_udp_split_eim_ports, 0, sizeof(t->peer_udp_split_eim_ports));
    t->peer_udp_pba_lo = t->peer_udp_pba_hi = 0;
    t->peer_udp_pba_tip1 = t->peer_udp_pba_tip2 = 0;
    t->peer_udp_multi_pba_count = 0;
    memset(t->peer_udp_multi_pba_lo, 0, sizeof(t->peer_udp_multi_pba_lo));
    memset(t->peer_udp_multi_pba_hi, 0, sizeof(t->peer_udp_multi_pba_hi));
    t->peer_udp_mod_step = 0;
    t->peer_udp_mod_rem = 0;
    t->peer_udp_hashed_pool_count = 0;
    memset(t->peer_udp_hashed_pools, 0, sizeof(t->peer_udp_hashed_pools));
    t->peer_udp_rate = 0;
    t->peer_udp_learned_at = 0;
    int split = op_integer(j, "symSplit") == 1;
    int escalated = op_integer(j, "symEscalated") == 1;
    int dual_seq = op_integer(j, "symDualSeq") == 1;
    uint16_t width = 0;
    if (base && base <= 65535 && count)
        width = (split || escalated)
                    ? sym_window_hard_cap(count > 65535 ? 65535 : (uint16_t)count)
                    : sym_window_cap(count > 65535 ? 65535 : (uint16_t)count);
    if (width < 2) {
        t->sym_base = t->sym_count = 0;
        t->sym_split = 0;
        t->sym_escalated = 0;
        t->sym_dual_seq = 0;
        t->udp_peer_kind = 0;
        return;
    }
    t->sym_base = (uint16_t)base;
    t->sym_count = width;
    t->sym_split = split;
    t->sym_escalated = escalated;
    t->sym_dual_seq = dual_seq;
    t->sym_up = op_integer(j, "symUp") ? 1 : 0;
    /* What the peer offered, for the role decision below. */
    t->udp_peer_kind = (split || escalated) ? 2 : 1;
    {
        uint64_t srate = op_integer(j, "symRate");
        t->peer_udp_rate = (srate > 0 && srate <= UDP_SYM_RATE_MAX) ? (unsigned)srate : 0u;
        t->peer_udp_learned_at = calibrated_learned_at(c, j, mono());
    }
    t->peer_udp_addr_only = op_integer(j, "udpAddrOnly") == 1;
    t->peer_udp_dest_hashed = op_integer(j, "udpDestHashed") == 1;
    t->peer_udp_split_eim = op_integer(j, "udpSplitEim") == 1;
    if (t->peer_udp_split_eim) {
        if (t->sym_base >= 1024u)
            t->peer_udp_split_eim_ports[t->peer_udp_split_eim_count++] = t->sym_base;
        json_object *ep = json_object_object_get(j, "udpSplitEimPorts");
        if (ep && json_object_is_type(ep, json_type_array)) {
            unsigned ne = (unsigned)json_object_array_length(ep);
            for (unsigned i = 0; i < ne && t->peer_udp_split_eim_count < 4u; ++i) {
                json_object *ej = json_object_array_get_idx(ep, i);
                int64_t ev = ej ? json_object_get_int64(ej) : 0;
                if (ev < 1024 || ev > 65535)
                    continue;
                int dup = 0;
                for (unsigned k = 0; k < t->peer_udp_split_eim_count; ++k)
                    if (t->peer_udp_split_eim_ports[k] == (uint16_t)ev) {
                        dup = 1;
                        break;
                    }
                if (!dup)
                    t->peer_udp_split_eim_ports[t->peer_udp_split_eim_count++] = (uint16_t)ev;
            }
        }
        if (alt >= 1024u && alt <= UINT16_MAX && t->peer_udp_split_eim_count < 4u) {
            int dup = 0;
            for (unsigned k = 0; k < t->peer_udp_split_eim_count; ++k)
                if (t->peer_udp_split_eim_ports[k] == (uint16_t)alt) {
                    dup = 1;
                    break;
                }
            if (!dup)
                t->peer_udp_split_eim_ports[t->peer_udp_split_eim_count++] = (uint16_t)alt;
        }
    }
    {
        uint64_t pba_lo = op_integer(j, "udpPbaLo"), pba_hi = op_integer(j, "udpPbaHi");
        if (pba_lo >= 1024u && pba_hi <= 65535u && pba_hi > pba_lo &&
            pba_hi - pba_lo + 1u <= NAT_PBA_MAX_SPAN) {
            t->peer_udp_pba_lo = (uint16_t)pba_lo;
            t->peer_udp_pba_hi = (uint16_t)pba_hi;
            uint64_t tip1 = op_integer(j, "udpPbaTip1"), tip2 = op_integer(j, "udpPbaTip2");
            if (tip1 >= pba_lo && tip1 <= pba_hi)
                t->peer_udp_pba_tip1 = (uint16_t)tip1;
            if (tip2 >= pba_lo && tip2 <= pba_hi && tip2 != tip1)
                t->peer_udp_pba_tip2 = (uint16_t)tip2;
        }
        json_object *umpba = json_object_object_get(j, "udpMultiPba");
        if (umpba && json_object_is_type(umpba, json_type_array)) {
            unsigned len = (unsigned)json_object_array_length(umpba);
            if (len >= 4u && len <= 8u && (len & 1u) == 0u) {
                unsigned cnt = len / 2u;
                int ok = 1;
                for (unsigned i = 0; i < cnt; ++i) {
                    int64_t lo = json_object_get_int64(json_object_array_get_idx(umpba, i * 2u));
                    int64_t hi = json_object_get_int64(json_object_array_get_idx(umpba, i * 2u + 1u));
                    if (lo < 1024 || hi > 65535 || hi <= lo || (hi - lo + 1) > 1024) {
                        ok = 0;
                        break;
                    }
                    t->peer_udp_multi_pba_lo[i] = (uint16_t)lo;
                    t->peer_udp_multi_pba_hi[i] = (uint16_t)hi;
                }
                if (ok)
                    t->peer_udp_multi_pba_count = (uint8_t)cnt;
            }
        }
        uint64_t umstep = op_integer(j, "udpModStep");
        uint64_t umrem = op_integer(j, "udpModRem");
        if (umstep >= 2ull && umstep <= 64ull && umrem < umstep) {
            t->peer_udp_mod_step = (uint8_t)umstep;
            t->peer_udp_mod_rem = (uint8_t)umrem;
        }
    }
    if (split && width >= 4 && base == op_integer(j, "coneNatPort") &&
        alt && alt <= UINT16_MAX &&
        (abs((int)alt - (int)base) >= 2 * SYM_WINDOW_HARD ||
         (t->peer_udp_split_eim && alt >= 1024u && alt != base)))
        t->sym_alt_base = (uint16_t)alt;
    else if (t->peer_udp_split_eim && t->peer_udp_split_eim_count >= 2u)
        t->sym_alt_base = t->peer_udp_split_eim_ports[1];
    if (dual_seq && seq_alt >= 1024u && seq_alt <= UINT16_MAX &&
        abs((int)seq_alt - (int)base) >= 2 * SYM_WINDOW_HARD)
        t->sym_seq_alt = (uint16_t)seq_alt;
    else if (dual_seq && t->sym_alt_base)
        t->sym_seq_alt = t->sym_alt_base;
    if (dual_seq) {
        t->peer_udp_seq_q[t->peer_udp_seq_q_count++] = t->sym_base;
        json_object *sq = json_object_object_get(j, "symSeqQueues");
        if (sq && json_object_is_type(sq, json_type_array)) {
            unsigned nq = (unsigned)json_object_array_length(sq);
            for (unsigned i = 0; i < nq && t->peer_udp_seq_q_count < DQ_QUEUE_MAX; ++i) {
                json_object *qj = json_object_array_get_idx(sq, i);
                int64_t qp = qj ? json_object_get_int64(qj) : 0;
                if (qp < 1024 || qp > 65535)
                    continue;
                int dup = 0;
                for (unsigned k = 0; k < t->peer_udp_seq_q_count; ++k) {
                    if (abs((int)qp - (int)t->peer_udp_seq_q[k]) < SYM_WINDOW_HARD) {
                        dup = 1;
                        break;
                    }
                }
                if (!dup)
                    t->peer_udp_seq_q[t->peer_udp_seq_q_count++] = (uint16_t)qp;
            }
        }
        if (t->peer_udp_seq_q_count == 1u && t->sym_seq_alt >= 1024u &&
            abs((int)t->sym_seq_alt - (int)t->sym_base) >= SYM_WINDOW_HARD)
            t->peer_udp_seq_q[t->peer_udp_seq_q_count++] = t->sym_seq_alt;
    }
    {
        json_object *hp = json_object_object_get(j, "udpHashedPools");
        if (hp && json_object_is_type(hp, json_type_array)) {
            unsigned nh = (unsigned)json_object_array_length(hp);
            for (unsigned i = 0; i < nh && t->peer_udp_hashed_pool_count < TCP_POOL_ADDR_MAX; ++i) {
                json_object *hj = json_object_array_get_idx(hp, i);
                int64_t hv = hj ? json_object_get_int64(hj) : 0;
                if (hv < 1024 || hv > 65535)
                    continue;
                int dup = 0;
                for (unsigned k = 0; k < t->peer_udp_hashed_pool_count; ++k)
                    if (abs((int)hv - (int)t->peer_udp_hashed_pools[k]) < 64) {
                        dup = 1;
                        break;
                    }
                if (!dup)
                    t->peer_udp_hashed_pools[t->peer_udp_hashed_pool_count++] = (uint16_t)hv;
            }
        }
    }
    t->peer_udp_blade_count = 0;
    t->peer_udp_blades_at = 0;
    json_object *ublades = json_object_object_get(j, "udpPoolBlades");
    if (ublades && json_object_is_type(ublades, json_type_array)) {
        unsigned nb = (unsigned)json_object_array_length(ublades);
        if (nb >= 3 && (nb % 3u) == 0 && nb / 3u <= TCP_POOL_ADDR_MAX) {
            unsigned ncount = nb / 3u;
            tcp_blade parsed[TCP_POOL_ADDR_MAX] = {0};
            int valid = 1;
            for (unsigned i = 0; i < ncount; ++i) {
                json_object *ip_j = json_object_array_get_idx(ublades, i * 3u);
                json_object *port_j = json_object_array_get_idx(ublades, i * 3u + 1u);
                json_object *rate_j = json_object_array_get_idx(ublades, i * 3u + 2u);
                const char *text = ip_j ? json_object_get_string(ip_j) : NULL;
                int64_t bport = port_j ? json_object_get_int64(port_j) : 0;
                int64_t brate = rate_j ? json_object_get_int64(rate_j) : -1;
                if (!text || bport < 1 || bport > 65535 || brate < 0 ||
                    brate > (int64_t)TCP_BLADE_RATE_MAX ||
                    op_addr_from_text(&parsed[i].addr, text, (uint16_t)bport)) {
                    valid = 0;
                    break;
                }
                parsed[i].port = (uint16_t)bport;
                parsed[i].rate = (uint16_t)brate;
            }
            if (valid) {
                uint64_t learned = calibrated_learned_at(c, j, mono());
                for (unsigned i = 0; i < ncount; ++i) {
                    parsed[i].at = learned;
                    t->peer_udp_blades[i] = parsed[i];
                }
                t->peer_udp_blade_count = ncount;
                t->peer_udp_blades_at = learned;
            }
        }
    }
}
static inline void learn_sym_window(tunnel *t, json_object *j) {
    learn_sym_window_client(NULL, t, j);
}
/* Decide the mapping behaviour from observed mapped ports.  The first two come
 * from the same local socket talking to two different destinations, which is
 * what separates endpoint-independent mapping (cone) from per-destination
 * mapping (symmetric).  The third is the same probe from a second local port:
 * a small step in one direction means the next mapping can be predicted. */
static int nat_classify(uint16_t first, uint16_t second, uint16_t third) {
    if (first == second)
        return NAT_CONE;
    if (!third)
        return NAT_HARD_SYM;
    if (third == first)
        return NAT_CONE;
    if (third > first && third - first <= 100)
        return NAT_EASY_SYM_INC;
    if (first > third && first - third <= 100)
        return NAT_EASY_SYM_DEC;
    return NAT_HARD_SYM;
}
static int tunnel_by_id(fastp2p_client *c, uint64_t id) {
    for (int i = 0; i < NT; ++i)
        if (c->tunnels[i].state && c->tunnels[i].id == id)
            return i;
    return -1;
}
/* A tunnel is only usable for application traffic once its session is ready on
 * both sides.  Treating an active but unkeyed tunnel as usable is what makes an
 * application wait forever on a link that will never carry a frame. */
static int tunnel_ready(const tunnel *t) {
    if (t->state != T_ACTIVE)
        return 0;
    if (t->relay_link >= 0)
        return 0; /* A middle hop never owns an application session. */
    if (t->relay_wait)
        return t->keyed && t->relay_ready;
    return t->keyed && t->key_acked &&
           (t->transport != FASTP2P_TRANSPORT_QUIC || t->cert_checked);
}
static int tunnel_matches_rule(const tunnel *t, const app *a) {
    const char *peer = t->relay_wait ? t->relay_peer : t->peer;
    int transport_ok = (a->transport == t->transport) || (a->sdwan && !t->relay_wait);
    if (t->relay_link >= 0 || !transport_ok || strcmp(peer, a->peer))
        return 0;
    if (!t->relay_wait)
        return 1;
    if (a->no_relay)
        return 0;
    /* A pinned relay constrains only the relays this node asks for. When the
     * peer owns the session it has already picked a relay, and refusing to
     * join there would leave both ends punching different relays forever. */
    return !t->session_owner || !a->relay_node[0] || !strcmp(t->peer, a->relay_node);
}
static int active_tunnel(fastp2p_client *c, const char *peer, int transport) {
    for (int i = 0; i < NT; ++i)
        if (tunnel_ready(&c->tunnels[i]) && c->tunnels[i].transport == transport &&
            !strcmp(c->tunnels[i].relay_wait ? c->tunnels[i].relay_peer : c->tunnels[i].peer, peer))
            return i;
    return -1;
}
static int active_rule_tunnel(fastp2p_client *c, const app *a) {
    if (!a->no_relay && !a->relay_node[0]) {
        int ti = active_tunnel(c, a->peer, a->transport);
        if (ti >= 0 || !a->sdwan)
            return ti;
    }
    for (int i = 0; i < NT; ++i)
        if (tunnel_ready(&c->tunnels[i]) && c->tunnels[i].transport == a->transport &&
            tunnel_matches_rule(&c->tunnels[i], a))
            return i;
    for (int i = 0; i < NT; ++i)
        if (tunnel_ready(&c->tunnels[i]) && tunnel_matches_rule(&c->tunnels[i], a))
            return i;
    return -1;
}
static void close_overlay_now(fastp2p_client *c, int index, int notify) {
    overlay *o = &c->overlays[index];
    if (notify && o->tunnel_index >= 0 && c->tunnels[o->tunnel_index].state == T_ACTIVE) {
        json_object *j = json_object_new_object();
        op_ju(j, "id", o->id);
        tjson_sealed(c, &c->tunnels[o->tunnel_index], TUN_CLOSE, j);
        json_object_put(j);
    }
    if (o->socks_state == S_UDP) {
        uint64_t parent = o->id;
        for (int i = 0; i < NO; ++i)
            if (c->overlays[i].used && c->overlays[i].socks_parent == parent)
                close_overlay_now(c, i, 1);
    }
    if (o->socks_udp >= 0)
        op_close(o->socks_udp);
    if (o->fd >= 0 && !o->local_udp)
        op_close(o->fd);
    op_buffer_clear(&o->tx);
    op_buffer_clear(&o->early);
    if (o->socks_rx.data)
        OPENSSL_cleanse(o->socks_rx.data, o->socks_rx.len);
    op_buffer_clear(&o->socks_rx);
    memset(o, 0, sizeof(*o));
    o->fd = o->socks_udp = -1;
}
static void close_overlay(fastp2p_client *c, int index, int notify) {
    overlay *o = &c->overlays[index];
    if (!o->used)
        return;
    if (c->running && !c->stopping && (o->socks_state == S_TUNNEL || o->socks_state == S_ACK)) {
        socks_failure(c, index, 1);
        return;
    }
    close_overlay_now(c, index, notify);
}
static void release_relay(fastp2p_client *c, int index) {
    for (int i = 0; i < NRL; ++i) {
        relay_link *r = &c->relays[i];
        if (!r->used || (r->ta != index && r->tb != index))
            continue;
        int other = r->ta == index ? r->tb : r->ta;
        memset(r, 0, sizeof(*r));
        if (other >= 0 && other < NT && c->tunnels[other].state) {
            c->tunnels[other].relay_link = -1;
            c->tunnels[other].relay_ready = 0;
            close_tunnel(c, other, "relay peer disconnected");
        }
    }
}
/* Half-open relay joins would otherwise hold a slot forever: a client that
 * asked to relay and never got a partner leaks one entry per attempt, and the
 * table is what bounds how many sessions this node can relay. */
static void tick_relays(fastp2p_client *c, uint64_t now) {
    for (int i = 0; i < NRL; ++i) {
        relay_link *r = &c->relays[i];
        if (!r->used || (r->ta >= 0 && r->tb >= 0) || now <= r->deadline)
            continue;
        int side = r->ta >= 0 ? r->ta : r->tb;
        memset(r, 0, sizeof(*r));
        if (side >= 0 && side < NT && c->tunnels[side].state) {
            c->tunnels[side].relay_link = -1;
            c->tunnels[side].relay_ready = 0;
            close_tunnel(c, side, "relay join timed out");
        }
    }
}
static void close_tcp_candidates(tunnel *t) {
    for (unsigned i = 0; i < t->tcp_candidate_count; ++i) {
        if (t->tcp_candidates[i] >= 0) {
            if (t->tcp_candidates[i] != t->fd)
                op_close(t->tcp_candidates[i]);
            t->tcp_candidates[i] = -1;
        }
    }
    t->tcp_candidate_count = 0;
}
static void close_udp_candidates(tunnel *t) {
    for (unsigned i = 0; i < t->udp_candidate_count; ++i) {
        if (t->udp_candidates[i] >= 0) {
            if (t->udp_candidates[i] != t->fd)
                op_close(t->udp_candidates[i]);
            t->udp_candidates[i] = -1;
        }
    }
    t->udp_candidate_count = 0;
}
static void probe_close_aux(nat_probe *p) {
    if (!p || !p->aux_opened)
        return;
    for (int k = 0; k < UDP_AUX_PROBES; ++k) {
        if (p->aux_fd[k] >= 0) {
            op_close(p->aux_fd[k]);
            p->aux_fd[k] = -1;
        }
    }
    p->aux_opened = 0;
}
/* t->fd owns the active punch socket after a probe socket is adopted. */
static void probe_close(nat_probe *p) {
    probe_close_aux(p);
    if (p->fd >= 0 && !p->borrowed)
        op_close(p->fd);
    p->fd = -1;
}
static void probe_socket_close(tunnel *t) {
    for (int index = 0; index < OP_FAM_COUNT; ++index) {
        probe_close_aux(&t->probes[index]);
        op_socket fd = t->probes[index].fd;
        if (fd >= 0 && fd != t->fd && !t->probes[index].borrowed) {
            /* The probe dialled the gateway from the port the punch will listen on. A
             * normal close leaves it in TIME_WAIT, and a port in TIME_WAIT cannot be
             * listened on - the punch then accepted nothing while reporting success. */
            if (t->transport == FASTP2P_TRANSPORT_TCP)
                op_close_reset(fd);
            else
                op_close(fd);
        }
        t->probes[index].fd = -1;
    }
}
static void close_tunnel(fastp2p_client *c, int index, const char *reason) {
    tunnel *t = &c->tunnels[index];
    if (!t->state)
        return;
    char message[192];
    if (reason) {
        snprintf(message, sizeof(message), "%s", reason);
        reason = message;
    }
    uint64_t id = t->id;
    char failed_relay[32];
    failed_relay[0] = 0;
    /* Remember a relay hop that never carried an application session so the
     * next offer skips it; a hop that served traffic is not held against it. */
    if (t->relay_wait && t->peer[0])
        copy_string(failed_relay, sizeof(failed_relay), t->peer);
    if (reason && t->transport == FASTP2P_TRANSPORT_TCP && t->state == T_TCP_CONNECT &&
        !t->lan && t->peer_tcp_dependent &&
        c->tcp_nat.family[OP_FAM_V4].type == FP_NAT_DEPENDENT)
        punch_port_forget(c, t->peer);
    int peer_absent = reason && (!strcmp(reason, "peer offline") || !strcmp(reason, "unknown peer"));
    if (reason && !peer_absent && t->transport == FASTP2P_TRANSPORT_QUIC && !t->lan && !t->relay_wait &&
        !strcmp(t->mode, "udppunch") && t->family == OP_FAM_V4 && t->state == T_PUNCH &&
        !t->udp_pool_blade_count && !t->own_udp_split_eim &&
        (t->udp_punch_kind == 1 || t->own_sym_alt_base != 0 || t->own_sym_dual_seq)) {
        if (c->udp_easy_fail_streak < 16u)
            ++c->udp_easy_fail_streak;
    }
    int was_state = t->state;
    t->state = T_FREE;
    for (int i = 0; i < NO; ++i)
        if (c->overlays[i].used && c->overlays[i].tunnel_index == index)
            close_overlay(c, i, 0);
    for (int i = 0; i < NA; ++i)
        if (c->apps[i].used && c->apps[i].tunnel_index == index) {
            int was_synced = c->apps[i].synced;
            if (reason && c->apps[i].local && t->initiator && !t->lan && !t->relay_wait && !was_synced) {
                app *a = &c->apps[i];
                if (peer_absent) {
                    /* An offline peer never tested NAT traversal: do not burn QUIC
                     * rounds, trigger SD-WAN TCP witness probes, or flip IPv6->IPv4. */
                    a->attempts = 0;
                    a->sdwan_tcp_fallback = 0;
                    a->punch_since = 0;
                } else {
                    int reverse6 = t->attempted_ipv6 && t->udp_direct_port && t->udp_reverse_port6 &&
                                   t->udp_reverse6_supported && !t->udp_reverse6_retry;
                    int fallback = !reverse6 && t->attempted_ipv6 && !a->ipv4_retry &&
                                   family_usable(c, t, OP_FAM_V4);
                    a->udp_reverse6_retry = reverse6;
                    if (reverse6) {
                        emit(c, FASTP2P_EVENT_TUNNEL, t->id, 0, "IPv6 direct attempt failed; trying reverse UDP dialing");
                    } else if (fallback) {
                        a->ipv4_retry = 1;
                        a->udp_direct_tried = 0;
                        emit(c, FASTP2P_EVENT_TUNNEL, t->id, 0, "IPv6 direct attempt failed; retrying over IPv4");
                    } else if (t->udp_direct_port) {
                        a->udp_direct_tried = 1;
                    }
                    /* Listener attempts do not spend the ordinary punch rounds. */
                    if ((reverse6 || fallback || t->udp_direct_port) && a->attempts > 0)
                        --a->attempts;
                }
            }
            c->apps[i].tunnel_index = -1;
            c->apps[i].synced = 0;
            c->apps[i].link_deadline = 0;
            /* A failed round backs off instead of starting another one two seconds
             * later: new sockets, new ports and new log lines every two seconds never
             * improved the odds, they only churned. The delay doubles per failure up to
             * fifteen seconds and is cleared when a session comes up. */
            if (reason && t->lan && !was_synced) {
                /* A LAN probe that could not reach the peer should fall through to
                 * public NAT punching immediately without penalising fail_rounds. */
                c->apps[i].retry = mono();
            } else {
                ++c->apps[i].fail_rounds;
                c->apps[i].retry = mono() + app_retry_delay(c->apps[i].fail_rounds);
            }
            if (failed_relay[0] && c->apps[i].local && !was_synced) {
                app *a = &c->apps[i];
                int k = 0;
                while (k < a->relay_failed_count && strcmp(a->relay_failed[k].node, failed_relay))
                    ++k;
                if (k < 4) {
                    if (k == a->relay_failed_count)
                        ++a->relay_failed_count;
                    copy_string(a->relay_failed[k].node, sizeof(a->relay_failed[k].node), failed_relay);
                    a->relay_failed[k].until = mono() + 30 * NS;
                }
            }
            if (!c->apps[i].local)
                memset(&c->apps[i], 0, sizeof(c->apps[i]));
        }
    if (t->relay_link >= 0)
        release_relay(c, index);
    if (t->quic)
        opq_free(t->quic);
    probe_socket_close(t);
    if (t->fd >= 0) {
        if (t->transport == FASTP2P_TRANSPORT_TCP &&
            (was_state == T_TCP_CONNECT || was_state == T_TCP_DIRECT_CONNECT)) {
            struct linger lg = {1, 0};
            (void)op_setsockopt(t->fd, SOL_SOCKET, SO_LINGER, &lg, sizeof(lg));
        }
        op_close(t->fd);
    }
    if (!c->stopping && c->ws && c->public_port && c->listener[OP_FAM_V4] >= 0) {
        if (c->udp_listener[OP_FAM_V4] < 0)
            c->udp_listener[OP_FAM_V4] = socket_bound(1, NULL, c->public_port, BIND_PEER_LISTENER);
        if (family_wanted(c, OP_FAM_V6) && c->udp_listener[OP_FAM_V6] < 0)
            c->udp_listener[OP_FAM_V6] = socket_bound(1, "::", c->public_port, BIND_PEER_LISTENER);
    }
    if (t->listen_fd >= 0)
        op_close(t->listen_fd);
    if (t->alternate_fd >= 0)
        op_close(t->alternate_fd);
    close_cgn_sidecar(t);
    close_tcp_candidates(t);
    tcp_array_close(c, t);
    tcp_spray_close(c, t);
    close_udp_candidates(t);
    if (t->udp_sample.fd >= 0) {
        if (!t->udp_sample.borrowed_probe_fd)
            op_close(t->udp_sample.fd);
        t->udp_sample.fd = -1;
        t->udp_sample.borrowed_probe_fd = 0;
    }
    if (t->udp_sample.has_fd_alt && t->udp_sample.fd_alt >= 0) {
        op_close(t->udp_sample.fd_alt);
        t->udp_sample.fd_alt = -1;
        t->udp_sample.has_fd_alt = 0;
    }
    fp_tcp_punch_sample_free(t->tcp_sample);
    op_buffer_clear(&t->rx);
    op_buffer_clear(&t->tx);
    op_buffer_clear(&t->alternate_rx);
    fp_crypto_clear(&t->crypto);
    OPENSSL_cleanse(t->secret, sizeof(t->secret));
    memset(t, 0, sizeof(*t));
    t->fd = t->listen_fd = t->alternate_fd = t->cgn_sidecar_fd = t->cgn_udp_sidecar_fd = -1;
    t->udp_sample.fd = -1;
    t->spray_affinity_blade = -1;
    for (int p = 0; p < OP_FAM_COUNT; ++p)
        t->probes[p].fd = -1;
    t->relay_link = -1;
    if (reason)
        emit(c, FASTP2P_EVENT_ERROR, id, FASTP2P_EIO, reason);
}static int hex_value(char ch) {
    if (ch >= '0' && ch <= '9')
        return ch - '0';
    if (ch >= 'a' && ch <= 'f')
        return ch - 'a' + 10;
    if (ch >= 'A' && ch <= 'F')
        return ch - 'A' + 10;
    return -1;
}
static int secret_from_hex(const char *text, uint8_t out[FP_SESSION_SECRET]) {
    if (!text || strlen(text) != FP_SESSION_SECRET * 2)
        return -1;
    for (unsigned i = 0; i < FP_SESSION_SECRET; ++i) {
        int hi = hex_value(text[i * 2]), lo = hex_value(text[i * 2 + 1]);
        if (hi < 0 || lo < 0)
            return -1;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return 0;
}
static void secret_to_hex(const uint8_t *secret, char out[FP_SESSION_SECRET * 2 + 1]) {
    for (unsigned i = 0; i < FP_SESSION_SECRET; ++i)
        snprintf(out + i * 2, 3, "%02x", secret[i]);
}
static void push_session_to(fastp2p_client *c, const char *peer, uint64_t session,
                            const uint8_t *secret, const char *relay, int transport,
                            uint64_t tunnel_id) {
    char hex[FP_SESSION_SECRET * 2 + 1];
    json_object *j = json_object_new_object();
    secret_to_hex(secret, hex);
    /* "peer" names the sender so the receiver can validate the push against the
     * node it punched, and can address its acknowledgement back. */
    op_js(j, "peer", c->node);
    op_ju(j, "session", session);
    op_js(j, "secret", hex);
    op_js(j, "transport", transport == FASTP2P_TRANSPORT_TCP ? "tcp" : "quic");
    /* NAT ports can change and retries can reuse ports. Only the identifier
     * confirmed by the tunnel handshake identifies this connection. */
    op_ju(j, "tunnelID", tunnel_id);
    if (relay && *relay)
        op_js(j, "relay", relay);
    push(c, peer, PUSH_SESSION, j);
    json_object_put(j);
    OPENSSL_cleanse(hex, sizeof(hex));
}
static void push_session(fastp2p_client *c, tunnel *t, const char *relay) {
    push_session_to(c, t->peer, t->session, t->secret, relay, t->transport, t->id);
}
static void push_session_ack(fastp2p_client *c, const char *peer, uint64_t session,
                             uint64_t tunnel_id) {
    json_object *j = json_object_new_object();
    op_js(j, "peer", peer);
    op_ju(j, "session", session);
    op_ju(j, "tunnelID", tunnel_id);
    push(c, peer, PUSH_SESSION_ACK, j);
    json_object_put(j);
}
static int tunnel_has_users(const fastp2p_client *c, int index) {
    for (int i = 0; i < NA; ++i)
        if (c->apps[i].used && c->apps[i].tunnel_index == index)
            return 1;
    for (int i = 0; i < NO; ++i)
        if (c->overlays[i].used && c->overlays[i].tunnel_index == index)
            return 1;
    return 0;
}
static int reserve_tunnel_slot(fastp2p_client *c, uint64_t now) {
    for (int i = 0; i < NT; ++i)
        if (!c->tunnels[i].state)
            return i;
    /* Rule churn must not fill the table with permanently unused tunnels.
     * Only reclaim explicitly detached outgoing sessions, and only under
     * pressure after a quiet window. Incoming overlays count as users too. */
    uint64_t oldest = now;
    int slot = -1;
    for (int i = 0; i < NT; ++i) {
        tunnel *t = &c->tunnels[i];
        /* Only a tunnel the peer has confirmed as unused may be reclaimed, so a
         * stream that is still open on the far end is never cut. */
        if (!t->detached_at || !t->released || !t->initiator || !t->session_owner ||
            t->relay_wait || t->relay_link >= 0 || op_buffer_size(&t->rx) ||
            op_buffer_size(&t->tx) || (t->quic && opq_pending(t->quic)) ||
            tunnel_has_users(c, i))
            continue;
        uint64_t activity = t->last_payload > t->detached_at ? t->last_payload : t->detached_at;
        if (activity < oldest && now - activity >= 30 * NS) {
            oldest = activity;
            slot = i;
        }
    }
    if (slot >= 0) {
        char note[128];
        snprintf(note, sizeof(note),
                 "reclaimed tunnel %llu after the peer confirmed it is unused",
                 (unsigned long long)c->tunnels[slot].id);
        emit(c, FASTP2P_EVENT_TUNNEL, c->tunnels[slot].id, 0, note);
        close_tunnel(c, slot, NULL);
    }
    return slot;
}
/* The last local port used towards a peer: a dialer re-binds it so the mapping the
 * peer must open a window towards stays put. Peer-keyed, because the responder of
 * a rule that lives on the other node has no app to remember it in. */
static uint16_t punch_port_get(fastp2p_client *c, const char *peer) {
    for (int i = 0; i < 8; ++i)
        if (c->punch_ports[i].peer[0] && !strcmp(c->punch_ports[i].peer, peer))
            return c->punch_ports[i].port;
    return 0;
}
static void punch_port_note(fastp2p_client *c, const char *peer, uint16_t port) {
    if (!peer || !*peer || !port)
        return;
    int slot = -1, free_slot = -1;
    for (int i = 0; i < 8; ++i) {
        if (!c->punch_ports[i].peer[0]) {
            if (free_slot < 0)
                free_slot = i;
        } else if (!strcmp(c->punch_ports[i].peer, peer)) {
            slot = i;
            break;
        }
    }
    if (slot < 0)
        slot = free_slot; /* a full table keeps the old behaviour: no memory */
    if (slot < 0)
        return;
    if (!c->punch_ports[slot].peer[0])
        copy_string(c->punch_ports[slot].peer, sizeof(c->punch_ports[slot].peer), peer);
    if (c->punch_ports[slot].rounds >= TCP_DIALER_PORT_ROUNDS) {
        c->punch_ports[slot].port = 0;
        c->punch_ports[slot].rounds = 0;
    } else {
        c->punch_ports[slot].port = port;
        ++c->punch_ports[slot].rounds;
    }
}
static void punch_port_forget(fastp2p_client *c, const char *peer) {
    for (int i = 0; i < 8; ++i)
        if (c->punch_ports[i].peer[0] && !strcmp(c->punch_ports[i].peer, peer)) {
            c->punch_ports[i].port = 0;
            c->punch_ports[i].rounds = 0;
        }
}
/* Only a mapping that hands the same port back is worth pinning: the peer then
 * reaches us by dialling the port it was told. A carrier that answers with another
 * port keeps that mapping stable but unguessable, and pinning it just repeats the
 * same miss every round, so the port is rotated instead. */
static int punch_port_worth_keeping(uint16_t mapped, uint16_t local) {
    return local && mapped == local;
}
/* Whether the local port is pinned for the next round. Pinning is what keeps the
 * advertised external port valid, so it covers two cases: the NAT preserves the port,
 * or the mapping is destination-independent (it rewrites the port the same way every
 * time). Only a mapping that moves per destination has to rotate - there no single
 * external port can be pinned. */
static int punch_port_keep(uint16_t mapped, uint16_t local, int stable) {
    return local && (mapped == local || (mapped && stable));
}
static int tcp_prefer_low_conflict_port(const fastp2p_client *c) {
    return c && c->tcp_nat.family[OP_FAM_V4].type == FP_NAT_DEPENDENT &&
           c->tcp_preserve_hits > 0 && c->tcp_preserve_hits * 2u >= c->tcp_preserve_seen;
}
static uint16_t tcp_pick_low_conflict_port(void) {
    return (uint16_t)(TCP_PRESERVE_PORT_MIN + (unsigned)(random_id() % TCP_PRESERVE_PORT_SPAN));
}
static int new_tunnel(fastp2p_client *c, const char *peer, uint64_t id, int transport, int initiator) {
    if (!strcmp(peer, c->node))
        return -1;
    int i = reserve_tunnel_slot(c, mono());
    if (i < 0) {
        emit(c, FASTP2P_EVENT_ERROR, 0, FASTP2P_ELIMIT, "tunnel limit reached");
        return -1;
    }
    tunnel *t = &c->tunnels[i];
    memset(t, 0, sizeof(*t));
    t->fd = t->listen_fd = t->alternate_fd = t->cgn_sidecar_fd = t->cgn_udp_sidecar_fd = -1;
    t->udp_sample.fd = -1;
    t->spray_affinity_blade = -1;
    /* Zero is a valid descriptor: every probe slot must start closed or
     * the first probe would close whatever owns fd 0. */
    for (int p = 0; p < OP_FAM_COUNT; ++p)
        t->probes[p].fd = -1;
    t->relay_link = -1;
    t->state = T_REPLY;
    t->id = id;
    t->peer_id = op_node_id(peer);
    strcpy(t->peer, peer);
    /* Both transports pin: a pinned local port keeps the advertised mapping valid, and
     * that is what lets the peer's packets reach us at all. */
    t->prefer_local_port = punch_port_get(c, peer);
    /* Every tunnel object starts in T_REPLY; distinguish a stalled tunnel from
     * one that was never created. */
    char born[200];
    snprintf(born, sizeof(born), "tunnel created: peer %s (%s, %s) id %llu state %d",
             peer, initiator ? "initiator" : "responder",
             transport == FASTP2P_TRANSPORT_QUIC ? "quic" : "tcp",
             (unsigned long long)id, (int)t->state);
    emit(c, FASTP2P_EVENT_TUNNEL, id, 0, born);
    t->transport = transport;
    t->initiator = initiator;
    t->deadline = mono() + 15 * NS;
    if (initiator) {
        /* The side that opens the tunnel owns the session secret. */
        t->session = random_id();
        fp_random(t->secret, sizeof(t->secret));
        t->has_secret = t->session_owner = 1;
        if (fp_crypto_init(&t->crypto, t->secret, t->session, c->node_id, t->peer_id, 1)) {
            t->state = T_FREE;
            return -1;
        }
        t->keyed = 1;
    }
    return i;
}
static int udp_packet(op_socket fd, const op_addr *peer, uint16_t main, uint16_t sub,
                      json_object *j) {
    op_buffer b = {0};
    const char *s = j ? json_object_to_json_string_ext(j, JSON_C_TO_STRING_PLAIN) : "null";
    int rv = op_frame_add(&b, main, sub, s, strlen(s));
    if (!rv)
        rv = op_sendto(fd, b.data, b.len, MSG_DONTWAIT, &peer->u.sa, peer->len) != (op_ssize)b.len;
    op_buffer_clear(&b);
    return rv ? -1 : 0;
}
static int udp_probe_packet(op_socket fd, const op_addr *peer) {
    uint16_t lp = socket_port(fd);
    json_object *j = lp ? json_object_new_object() : NULL;
    if (j)
        op_ju(j, "localPort", lp);
    int rv = udp_packet(fd, peer, 2, 0, j);
    if (j)
        json_object_put(j);
    return rv;
}
/* 1 when the gateway itself can be probed over that family: it resolved an
 * address of it, and the probe port set is reachable there. Nothing in the
 * client opens a v6 probe against a v4-only gateway, so the old single-family
 * sequence is exactly what a v4 gateway still sees. */
static int gateway_has(const fastp2p_client *c, int index) {
    return c->gateway_families & family_bit(index) ? 1 : 0;
}
static int probe_running(const tunnel *t) {
    for (int index = 0; index < OP_FAM_COUNT; ++index)
        if (t->probes[index].state && t->probes[index].state != PROBE_DONE)
            return 1;
    return 0;
}
/* 1 when the peer published a usable endpoint of `family` and we can answer it
 * in that family too - our side needs either a mapping observation or, for a
 * LAN punch, a local address of the same family. */
static int family_usable(const fastp2p_client *c, const tunnel *t, int family) {
    if (family < 0 || family >= OP_FAM_COUNT)
        return 0;
    /* A family this host cannot open a socket for is never usable, however
     * reachable the peer looks in it. A dual-stack initiator publishes a v6
     * endpoint; an answering peer without any v6 address used to copy that choice
     * and spend its whole window on dials the kernel refused with EAFNOSUPPORT. */
    if (family == OP_FAM_V6 && !address_of_family(c->local_ip[OP_FAM_V6], OP_FAM_V6))
        return 0;
    if (!t->peer_ready[family] || !address_of_family(t->peer_text[family], family))
        return 0;
    if (t->lan)
        return family == OP_FAM_V4
                   ? (address_of_family(c->local_ip[OP_FAM_V4], OP_FAM_V4) ||
                      lan_collect_local_ipv4s(c, NULL, 0) > 0)
                   : address_of_family(c->local_ip[family], family);
    return t->mapped_ports[family] && address_of_family(t->mapped_text[family], family);
}
/* Which family to punch in (SPEC): a shared IPv6 is tried first because it
 * usually has no NAT in front of it at all, and IPv4 stays the compatibility
 * path an old peer can always answer. An old peer never publishes a v6
 * endpoint, so a mixed pair never leaves the v4 path here. */
static int choose_punch_family(const fastp2p_client *c, const tunnel *t) {
    if (!t->ipv4_only && family_usable(c, t, OP_FAM_V6))
        return OP_FAM_V6;
    if (family_usable(c, t, OP_FAM_V4))
        return OP_FAM_V4;
    return -1;
}
/* A borrowed probe socket belongs to the peer listener. Adopting it hands
 * ownership over: the client must not keep a second copy of the descriptor, or
 * closing the tunnel would break the listener that still pointed at it. */
static void adopt_borrowed_probe(fastp2p_client *c, tunnel *t, int family) {
    if (c->udp_listener[family] == t->probes[family].fd)
        c->udp_listener[family] = -1;
    if (c->stun.shared && c->stun.fd == t->probes[family].fd) {
        c->stun.fd = -1;
        c->stun.shared = 0;
        c->stun.phase = 0;
    }
    t->fd = t->probes[family].fd;
    t->probes[family].fd = -1;
}
/* Point the tunnel at `family`: active endpoints, the remote tuple and the
 * socket to punch with. For QUIC the probe socket of that family becomes the
 * punch socket and keeps the mapping that was advertised to the peer. */
static int use_punch_family(fastp2p_client *c, int index, int family) {
    tunnel *t = &c->tunnels[index];
    if (!family_usable(c, t, family))
        return -1;
    op_addr peer;
    if (op_addr_from_text(&peer, t->peer_text[family], t->remote_ports[family]))
        return -1;
    t->family = family;
    t->attempted_ipv6 = family == OP_FAM_V6;
    address_copy(t->ip, t->peer_text[family]);
    address_copy(t->mapped_ip, t->mapped_text[family]);
    t->remote_port = t->remote_ports[family];
    t->mapped_port = t->mapped_ports[family];
    op_addr_copy(&t->peer_addr, &peer);
    if (t->transport != FASTP2P_TRANSPORT_QUIC) {
        if (t->probes[family].local_port)
            t->local_port = t->probes[family].local_port;
        if (t->listen_fd >= 0 && (socket_family(t->listen_fd) != family ||
                                 socket_port(t->listen_fd) != t->local_port)) {
            op_close(t->listen_fd);
            t->listen_fd = -1;
        }
        return strcmp(t->mode, "tcppunch") ? 0 : tcp_punch_listen(c, index);
    }
    if (t->probes[family].fd >= 0) {
        op_socket previous = t->fd;
        if (t->probes[family].borrowed)
            adopt_borrowed_probe(c, t, family);
        else {
            t->fd = t->probes[family].fd;
            t->probes[family].fd = -1; /* t->fd owns the punch socket now */
        }
        if (previous >= 0 && previous != t->fd)
            op_close(previous);
    }
    if (t->fd >= 0 && socket_family(t->fd) != family) {
        op_close(t->fd);
        t->fd = -1;
    }
    if (t->fd < 0) {
        t->fd = socket_bound(1, tunnel_source_text(c, t, family), t->local_port, 1);
        if (t->fd < 0)
            return -1;
    }
    t->local_port = socket_port(t->fd);
    return 0;
}
/* Record one endpoint a peer published (SPEC). `text` is canonical, so a
 * v4-only peer only ever fills the v4 slot and every historical decision (the
 * active `ip`/`remote_port`, the punch target) sees the same values it did
 * before. A v6 endpoint is remembered alongside and only becomes active when
 * `use_punch_family` chooses it. */
static int tunnel_learn_peer(tunnel *t, const char *text, uint64_t port) {
    op_addr peer;
    if (!text || !*text || !port || port > 65535 ||
        op_addr_from_text(&peer, text, (uint16_t)port))
        return -1;
    int family = op_family_index(op_addr_family(&peer));
    if (family < 0)
        return -1;
    snprintf(t->peer_text[family], OP_ADDR_TEXT, "%s", text);
    t->remote_ports[family] = (uint16_t)port;
    t->peer_ready[family] = 1;
    if (!t->peer_addr.len) {
        op_addr_copy(&t->peer_addr, &peer);
        address_copy(t->ip, text);
        t->remote_port = (uint16_t)port;
        t->family = family;
    }
    return 0;
}
static int tunnel_set_lan_peer(tunnel *t, const char *text, uint16_t port) {
    op_addr peer;
    if (tunnel_learn_peer(t, text, port) || op_addr_from_text(&peer, text, port))
        return -1;
    if (t->family < 0 || t->family == OP_FAM_V4) {
        op_addr_copy(&t->peer_addr, &peer);
        address_copy(t->ip, text);
        t->remote_port = port;
        t->family = OP_FAM_V4;
    }
    return 0;
}
/* No gateway mapping probe answered, but a host without translation peers on its
 * business port: its own address and that port are the mapping, and answering the
 * peer with them keeps a no-relay link alive instead of falling through to the
 * relay. Returns 1 when the mapping was adopted and the peer can be answered. */
static int probe_fallback_mapping(fastp2p_client *c, int index) {
    tunnel *t = &c->tunnels[index];
    /* Only the mapping-probe stage of a UDP punch may adopt the business port.
     * Reaching it from a later timeout restarted a negotiation that had already
     * been published and replaced a socket another stage owned. */
    if ((t->state != T_REPLY && t->state != T_PROBE) || t->transport != FASTP2P_TRANSPORT_QUIC ||
        t->tcp_v2 || t->relay_wait || t->relay_link >= 0 || strcmp(t->mode, "udppunch"))
        return 0;
    if (nat_filter_level(&c->udp_filter, mono()) < 6 || !c->public_port)
        return 0;
    int family = family_wanted(c, OP_FAM_V4) && c->ip[OP_FAM_V4][0]
                     ? OP_FAM_V4
                     : family_wanted(c, OP_FAM_V6) && c->ip[OP_FAM_V6][0] ? OP_FAM_V6 : -1;
    if (family < 0)
        return 0;
    /* The business port cannot be bound twice - the listener owns it exclusively -
     * so borrow that socket the way the STUN exchange already does. Its mapping is
     * the port peers know, which is exactly what the answer needs. */
    op_socket fd = c->udp_listener[family];
    if (fd < 0)
        return 0;
    /* The slot may still hold this stage's own probe socket; close it before the
     * borrowed listener takes its place. */
    probe_close(&t->probes[family]);
    t->probes[family] = (nat_probe){.fd = fd};
    t->probes[family].borrowed = 1;
    t->probes[family].local_port = socket_port(fd);
    t->fd = -1;
    t->family = family;
    t->local_port = t->probes[family].local_port;
    t->mapped_port = t->local_port;
    t->mapped_ports[family] = t->local_port;
    /* c->ip can still be 0.0.0.0 when the control plane never learned this
     * address; the STUN exchange measured it independently, so publish that
     * instead of answering the peer with an unusable address. */
    const char *mapped_ip = c->ip[family];
    char stun_text[OP_ADDR_TEXT] = "";
    if (!addr_text_set(mapped_ip) || !address_of_family(mapped_ip, family)) {
        if (!c->stun.mapped_seen ||
            op_family_index(op_addr_family(&c->stun.mapped)) != family)
            return 0;
        if (op_addr_text(&c->stun.mapped, stun_text, sizeof(stun_text)) ||
            !address_of_family(stun_text, family))
            return 0;
        mapped_ip = stun_text;
    }
    snprintf(t->mapped_text[family], OP_ADDR_TEXT, "%s", mapped_ip);
    char note[176];
    snprintf(note, sizeof(note),
             "no gateway mapping probe; answering with the business port %u (no translation)",
             (unsigned)t->local_port);
    emit(c, FASTP2P_EVENT_TUNNEL, t->id, 0, note);
    probe_complete(c, index);
    return 1;
}

static int probe_round(fastp2p_client *c, int index, uint64_t now);

static int public_v4_no_nat_ip(const fastp2p_client *c, char out[OP_ADDR_TEXT]) {
    if (!c || !family_wanted(c, OP_FAM_V4) || nat_filter_level(&c->udp_filter, mono()) < 6)
        return 0;
    const char *ip = c->ip[OP_FAM_V4];
    if (addr_text_set(ip) && address_of_family(ip, OP_FAM_V4)) {
        snprintf(out, OP_ADDR_TEXT, "%s", ip);
        return 1;
    }
    if (c->stun.mapped_seen && op_family_index(op_addr_family(&c->stun.mapped)) == OP_FAM_V4) {
        char stun_text[OP_ADDR_TEXT] = "";
        if (!op_addr_text(&c->stun.mapped, stun_text, sizeof(stun_text)) &&
            address_of_family(stun_text, OP_FAM_V4)) {
            snprintf(out, OP_ADDR_TEXT, "%s", stun_text);
            return 1;
        }
    }
    return 0;
}

static int probe_synth_public_v4(fastp2p_client *c, tunnel *t) {
    if (!c || !t || t->transport != FASTP2P_TRANSPORT_QUIC || t->lan || t->relay_wait ||
        strcmp(t->mode, "udppunch"))
        return 0;
    char pub_v4[OP_ADDR_TEXT] = "";
    if (!public_v4_no_nat_ip(c, pub_v4))
        return 0;
    nat_probe *p = &t->probes[OP_FAM_V4];
    probe_close(p);
    *p = (nat_probe){.fd = -1};
    if (!t->initiator && t->udp_direct_port && c->udp_listener[OP_FAM_V4] >= 0 && c->public_port) {
        p->local_port = c->public_port;
        p->mapped_port = c->public_port;
        address_copy(p->mapped_ip, pub_v4);
        p->state = PROBE_DONE;
        return 1;
    }
    op_socket fd = -1;
    if (t->prefer_local_port && t->prefer_local_port != c->public_port)
        fd = socket_bound(1, c->local_ip[OP_FAM_V4], t->prefer_local_port, 1);
    if (fd < 0)
        fd = socket_bound(1, c->local_ip[OP_FAM_V4], 0, 1);
    if (fd < 0)
        return 0;
    p->fd = fd;
    p->local_port = socket_port(fd);
    p->mapped_port = p->local_port;
    address_copy(p->mapped_ip, pub_v4);
    p->state = PROBE_DONE;
    return 1;
}

static int start_probe(fastp2p_client *c, int index) {
    tunnel *t = &c->tunnels[index];
    probe_socket_close(t);
    for (int i = 0; i < OP_FAM_COUNT; ++i) {
        t->probes[i] = (nat_probe){.fd = -1};
        t->mapped_ports[i] = 0;
        t->mapped_text[i][0] = 0;
    }
    if (t->lan) {
        if (t->fd >= 0)
            op_close(t->fd);
        /* Both peers have a private address for each other, so the gateway's
         * mapped address is not needed: exchange local ports and punch on the
         * LAN.  Going through the public address instead would need NAT
         * hairpin support, which is what made these links fail. The LAN socket
         * is opened in whichever family the two ends actually share, falling
         * back to IPv4 when only IPv4 is in common - the old behaviour. */
        int family = family_wanted(c, OP_FAM_V6) &&
                             address_of_family(c->local_ip[OP_FAM_V6], OP_FAM_V6) &&
                             t->peer_ready[OP_FAM_V6]
                         ? OP_FAM_V6
                         : OP_FAM_V4;
        t->fd = socket_bound(t->transport == FASTP2P_TRANSPORT_QUIC,
                             tunnel_source_text(c, t, family), 0, 1);
        if (t->fd < 0)
            return -1;
        t->family = family;
        t->local_port = socket_port(t->fd);
        t->mapped_port = t->local_port;
        t->mapped_ports[family] = t->local_port;
        probe_complete(c, index);
        return 0;
    }
    if (t->fd >= 0) {
        op_close(t->fd);
        t->fd = -1;
    }
    t->deadline = mono() + 5 * NS;
    /* One probe set per family the gateway can actually be reached in. On an
     * IPv4-only gateway (or an IPv4-resolving hostname) this is a single v4
     * probe: the same socket, the same 2/0 to port 27180, byte-identical to the
     * old sequence. */
    int started = 0, pending = 0;
    for (int family = 0; family < OP_FAM_COUNT; ++family) {
        if ((t->ipv4_only && family != OP_FAM_V4) || !family_wanted(c, family))
            continue;
        if (family == OP_FAM_V4 && !t->lan && !t->relay_wait &&
            t->transport == FASTP2P_TRANSPORT_QUIC && !strcmp(t->mode, "udppunch")) {
            int direct_public = !t->initiator && t->udp_direct_port &&
                                c->udp_listener[OP_FAM_V4] >= 0 && c->public_port;
            int gw_v4_down = !gateway_has(c, OP_FAM_V4) ||
                             (c->nat[OP_FAM_V4].type == NAT_UNKNOWN && c->nat[OP_FAM_V4].phase == 0);
            if ((direct_public || gw_v4_down) && probe_synth_public_v4(c, t)) {
                ++started;
                continue;
            }
        }
        if (family == OP_FAM_V6 && gateway_has(c, OP_FAM_V4)) {
            if (!t->initiator && !t->peer_ready[OP_FAM_V6])
                continue;
            if (c->gw_v6_probe_dead_until && mono() < c->gw_v6_probe_dead_until)
                continue;
        }
        if (!gateway_has(c, family))
            continue;
        /* A dialer re-binds the port it used last round, so its mapping towards
         * the peer does not move while the peer is opening its window. */
        op_socket fd = -1;
        int preferred_missed = 0;
        if (family == OP_FAM_V4 && t->prefer_local_port) {
            fd = socket_bound(t->transport == FASTP2P_TRANSPORT_QUIC, c->local_ip[family],
                              t->prefer_local_port, 1);
            preferred_missed = fd < 0;
        }
        if (fd < 0 && family == OP_FAM_V4 && t->transport == FASTP2P_TRANSPORT_TCP && !t->lan &&
            tcp_prefer_low_conflict_port(c)) {
            for (int k = 0; k < 4 && fd < 0; ++k)
                fd = socket_bound(0, c->local_ip[family], tcp_pick_low_conflict_port(), 1);
        }
        if (fd < 0)
            fd = socket_bound(t->transport == FASTP2P_TRANSPORT_QUIC, c->local_ip[family], 0, 1);
        if (fd < 0)
            continue;
        if (preferred_missed) {
            char note[128];
            snprintf(note, sizeof(note),
                     "punch preferred local port %u unavailable, using %u",
                     (unsigned)t->prefer_local_port, (unsigned)socket_port(fd));
            emit(c, FASTP2P_EVENT_TUNNEL, t->id, 0, note);
        }
        t->probes[family].fd = fd;
        t->probes[family].local_port = socket_port(fd);
        t->probes[family].response_len = 0;
        t->probes[family].last_rx = mono();
        t->probes[family].deadline = mono() + (family == OP_FAM_V4 ? 5 * NS : 1200 * MS);
        op_addr peer = c->gateway_addr[family];
        op_addr_set_port(&peer, UDP_MAPPING_PROBE_PORT);
        if (t->transport == FASTP2P_TRANSPORT_QUIC) {
            t->probes[family].state = PROBE_UDP;
            if (udp_probe_packet(fd, &peer)) {
                op_close(fd);
                t->probes[family].fd = -1;
                t->probes[family].state = PROBE_FREE;
                continue;
            }
            if (family == OP_FAM_V4 && !t->relay_wait && sym_window_kind(c->nat[family].type)) {
                t->probes[family].sample_udp_ports = 1;
                for (uint16_t i = 1; i < UDP_MAPPING_SAMPLES; ++i) {
                    op_addr_set_port(&peer, (uint16_t)(UDP_MAPPING_PROBE_PORT + i));
                    udp_probe_packet(fd, &peer);
                }
                if (c->nat[family].udp_addr_only == 1 || c->nat[family].type == NAT_HARD_SYM) {
                    op_addr gw0 = c->gateway_addr[family];
                    op_addr_set_port(&gw0, UDP_MAPPING_PROBE_PORT);
                    for (int k = 0; k < UDP_AUX_PROBES; ++k)
                        t->probes[family].aux_fd[k] = -1;
                    t->probes[family].aux_opened = 1;
                    for (int k = 0; k < UDP_AUX_PROBES; ++k) {
                        op_socket afd = socket_bound(1, c->local_ip[family], 0, 0);
                        if (afd < 0)
                            continue;
                        if (udp_probe_packet(afd, &gw0)) {
                            op_close(afd);
                            continue;
                        }
                        t->probes[family].aux_fd[k] = afd;
                    }
                }
            }
        } else {
            t->probes[family].state = PROBE_CONNECT;
            if (op_connect(fd, &peer.u.sa, peer.len) && errno != EINPROGRESS) {
                op_close(fd);
                t->probes[family].fd = -1;
                t->probes[family].state = PROBE_FREE;
                continue;
            }
        }
        ++started;
        ++pending;
    }
    if (!started) {
        if (probe_fallback_mapping(c, index))
            return 0;
        return -1;
    }
    t->state = T_PROBE;
    if (!pending)
        return probe_round(c, index, mono()) < 0 ? -1 : 0;
    return 0;
}
static void read_udp_mapping(fastp2p_client *c, nat_probe *p, int family, uint64_t now) {
    int count = p->sample_udp_ports ? UDP_MAPPING_SAMPLES : 1;
    for (int i = 0; i < count; ++i) {
        uint8_t data[1024];
        op_addr from = {0};
        from.len = (op_socklen)sizeof(from.u.storage);
        op_ssize n = op_recvfrom(p->fd, data, sizeof(data), MSG_DONTWAIT, &from.u.sa, &from.len);
        if (n < 0)
            break;
        int slot = (int)op_addr_port(&from) - UDP_MAPPING_PROBE_PORT;
        if (n < 8 || slot < 0 || slot >= count || p->udp_ports[slot] ||
            op_u16(data + 4) != 2 || op_u16(data + 6) != 0 ||
            op_u32(data) != (uint32_t)(n - 8) || !op_addr_equal(&from, &c->gateway_addr[family]))
            continue;
        json_object *j = op_json(data + 8, (size_t)n - 8);
        uint64_t port = op_integer(j, "port");
        op_addr mapped;
        if (port && port <= UINT16_MAX &&
            !op_addr_from_text(&mapped, op_string(j, "IP"), (uint16_t)port) &&
            op_addr_family(&mapped) == op_index_family(family)) {
            p->udp_ports[slot] = (uint16_t)port;
            p->udp_server_ms[slot] = op_integer(j, "serverMonoMs");
            if (family == OP_FAM_V4) {
                p->udp_ips[slot] = mapped.u.in.sin_addr.s_addr;
                record_observed_udp_ttl(c, p->fd, op_integer(j, "obsTtl"));
            }
            if (!slot) {
                p->mapped_port = (uint16_t)port;
                op_addr_text(&mapped, p->mapped_ip, sizeof(p->mapped_ip));
                p->last_rx = now;
            }
        }
        if (j)
            json_object_put(j);
    }
    if (family == OP_FAM_V4 && p->aux_opened) {
        for (int k = 0; k < UDP_AUX_PROBES; ++k) {
            if (p->aux_fd[k] < 0 || p->udp_aux_ports[k])
                continue;
            uint8_t data[1024];
            op_addr from = {0};
            from.len = (op_socklen)sizeof(from.u.storage);
            op_ssize n = op_recvfrom(p->aux_fd[k], data, sizeof(data), MSG_DONTWAIT, &from.u.sa, &from.len);
            if (n < 8 || op_addr_port(&from) != UDP_MAPPING_PROBE_PORT ||
                op_u16(data + 4) != 2 || op_u16(data + 6) != 0 ||
                op_u32(data) != (uint32_t)(n - 8) || !op_addr_equal(&from, &c->gateway_addr[family]))
                continue;
            json_object *j = op_json(data + 8, (size_t)n - 8);
            uint64_t port = op_integer(j, "port");
            op_addr mapped;
            if (port >= 1024u && port <= UINT16_MAX &&
                !op_addr_from_text(&mapped, op_string(j, "IP"), (uint16_t)port) &&
                op_addr_family(&mapped) == AF_INET) {
                p->udp_aux_ports[k] = (uint16_t)port;
                p->udp_aux_ips[k] = mapped.u.in.sin_addr.s_addr;
            }
            if (j)
                json_object_put(j);
            op_close(p->aux_fd[k]);
            p->aux_fd[k] = -1;
        }
    }
}

/* One round of the per-family mapping probes a tunnel is waiting on. Returns 1
 * when the negotiation has been published, -1 when the tunnel was closed, 0
 * while still waiting.
 *
 * The IPv4 probe keeps the old exchange and the old five-second budget
 * untouched. The IPv6 probe runs the same exchange against the gateway's v6
 * address but on a shorter budget and as an **advisory** measurement: if v6 is
 * unreachable (a gateway that resolves AAAA but filters UDP v6), the tunnel
 * still goes out on the IPv4 answer at the same moment it would have in the old
 * build, so a broken v6 path can never make a previously working link slower
 * or fail. */
/* A completed measurement in the other family means this tunnel can still be
 * published when the preferred family's probe fails: its result must not be
 * thrown away with the family that happened to be primary. */
static int other_family_answered(const tunnel *t, int required) {
    int other = required == OP_FAM_V4 ? OP_FAM_V6 : OP_FAM_V4;
    return t->probes[other].state == PROBE_DONE && t->probes[other].mapped_port != 0;
}
/* Closes the tunnel when the preferred family failed and nothing else answered;
 * returns 1 when the caller must stop. */
static int required_family_failed(fastp2p_client *c, int index, int family, const char *reason) {
    int required = primary_family(c);
    if (family != required || other_family_answered(&c->tunnels[index], required))
        return 0;
    close_tunnel(c, index, reason);
    return 1;
}
static int probe_round(fastp2p_client *c, int index, uint64_t now) {
    tunnel *t = &c->tunnels[index];
    int pending = 0, answered = 0;
    int required = primary_family(c);
    for (int family = 0; family < OP_FAM_COUNT; ++family) {
        nat_probe *p = &t->probes[family];
        if (p->state == PROBE_FREE)
            continue;
        if (p->state == PROBE_DONE) {
            ++answered;
            continue;
        }
        if (p->fd < 0) {
            p->state = PROBE_FREE;
            continue;
        }
        uint64_t probe_deadline = family == required ? t->deadline : p->deadline;
        if (other_family_answered(t, family)) {
            uint64_t budget = family == OP_FAM_V4 ? 5 * NS : 1200 * MS;
            uint64_t started_at = p->deadline > budget ? p->deadline - budget : 0;
            uint64_t fast_cap = started_at + (family == OP_FAM_V6 ? 600 * MS : 1200 * MS);
            if (fast_cap < probe_deadline)
                probe_deadline = fast_cap;
        }
        if (now > probe_deadline) {
            if (family == OP_FAM_V4 && probe_synth_public_v4(c, t)) {
                ++answered;
                continue;
            }
            if (family == required && !other_family_answered(t, required)) {
                if (probe_fallback_mapping(c, index))
                    return 1;
                close_tunnel(c, index, "peer NAT mapping discovery timed out");
                return -1;
            }
            if (family == required)
                emit(c, FASTP2P_EVENT_TUNNEL, t->id, 0,
                     "preferred mapping probe timed out; publishing the other family");
            if (family == OP_FAM_V6 && t->probes[OP_FAM_V4].state == PROBE_DONE &&
                t->probes[OP_FAM_V4].mapped_port)
                c->gw_v6_probe_dead_until = now + 120 * NS;
            probe_close(p);
            p->fd = -1;
            p->state = PROBE_FREE; /* advisory only: drop it and keep going */
            continue;
        }
        ++pending;
        if (p->state == PROBE_CONNECT) {
            int rv = connect_ready(p->fd);
            if (rv < 0) {
                if (required_family_failed(c, index, family, "TCP NAT connection failed"))
                    return -1;
                probe_close(p);
                p->fd = -1;
                p->state = PROBE_FREE;
                --pending;
                continue;
            }
            if (rv > 0) {
                const char marker = c->gateway_tcp_probe_v4
                                        ? '4'
                                        : (c->gateway_tcp_probe_v2 || c->gateway_tcp_probe_v3 ? '2' : '1');
                if (op_send(p->fd, &marker, 1, MSG_NOSIGNAL) != 1) {
                    if (required_family_failed(c, index, family, "TCP NAT marker failed"))
                        return -1;
                    probe_close(p);
                    p->fd = -1;
                    p->state = PROBE_FREE;
                    --pending;
                    continue;
                }
                p->state = PROBE_READ;
                p->last_rx = now;
            }
            continue;
        }
        if (p->state == PROBE_READ) {
            op_ssize n = op_recv(p->fd, p->response + p->response_len,
                                 sizeof(p->response) - 1 - p->response_len, MSG_DONTWAIT);
            if (n > 0) {
                p->response_len += (size_t)n;
                p->response[p->response_len] = 0;
                p->last_rx = now;
            } else if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
                if (required_family_failed(c, index, family, "TCP NAT response failed"))
                    return -1;
                probe_close(p);
                p->fd = -1;
                p->state = PROBE_FREE;
                --pending;
                continue;
            }
            /* A V3 gateway delimits the echo record with a newline, and the v6
             * form is bracketed ("[addr]:port"). A V2 gateway also delimits it;
             * only a legacy gateway needs the old quiet-period boundary, where
             * a split arrival must not be read as a complete shorter port. */
            int delimited = c->gateway_tcp_probe_v2 || c->gateway_tcp_probe_v3 ||
                            c->gateway_tcp_probe_v4;
            if (p->response_len && (delimited || now - p->last_rx >= 20 * MS)) {
                op_addr mapped;
                unsigned obs_ttl = 0;
                size_t length = p->response_len;
                if (!delimited)
                    p->response[length++] = '\n';
                int parsed = fp_tcp_echo_response_ext((uint8_t *)p->response, length, &mapped,
                                                      &obs_ttl);
                if (parsed < 0) {
                    if (required_family_failed(c, index, family, "invalid TCP NAT response"))
                        return -1;
                    probe_close(p);
                    p->fd = -1;
                    p->state = PROBE_FREE;
                    --pending;
                    continue;
                }
                if (parsed > 0 && op_family_index(op_addr_family(&mapped)) == family) {
                    if (obs_ttl > 0 && family == OP_FAM_V4)
                        record_observed_udp_ttl(c, p->fd, obs_ttl);
                    op_addr_text(&mapped, p->mapped_ip, sizeof(p->mapped_ip));
                    p->mapped_port = op_addr_port(&mapped);
                    if (family == OP_FAM_V6)
                        c->gw_v6_probe_dead_until = 0;
                    p->state = PROBE_DONE;
                    ++answered;
                    /* This probe finished inside this round: do not let it count
                     * as still pending, so a v4-only tunnel publishes on the
                     * same step the old code did. */
                    --pending;
                }
            }
            continue;
        }
        if (p->state == PROBE_UDP) {
            read_udp_mapping(c, p, family, now);
            if (p->mapped_port &&
                (!p->sample_udp_ports || (p->udp_ports[1] && p->udp_ports[2] && p->udp_ports[3]) ||
                 now - p->last_rx >= UDP_MAPPING_SAMPLE_WAIT ||
                 now + UDP_MAPPING_SAMPLE_WAIT >= probe_deadline)) {
                if (family == OP_FAM_V6)
                    c->gw_v6_probe_dead_until = 0;
                probe_close_aux(p);
                p->state = PROBE_DONE;
                ++answered;
                --pending;
            } else if (!p->mapped_port && now >= p->last_rx + 250 * MS && gateway_has(c, family)) {
                op_addr gw_peer = c->gateway_addr[family];
                op_addr_set_port(&gw_peer, UDP_MAPPING_PROBE_PORT);
                (void)udp_probe_packet(p->fd, &gw_peer);
                p->last_rx = now;
            }
        }
    }
    if (!answered && !pending) {
        /* Every family was dropped (advisory timeouts included): nothing is left
         * to publish, so end the attempt instead of sitting in T_PROBE. */
        close_tunnel(c, index, "NAT mapping probe failed for every family");
        return -1;
    }
    if (!answered || pending)
        return 0;
    /* Adopt the answers, then choose which family this tunnel will punch in
     * before publishing, so the negotiation carries one consistent pair. */
    for (int family = 0; family < OP_FAM_COUNT; ++family) {
        if (t->probes[family].state != PROBE_DONE)
            continue;
        t->mapped_ports[family] = t->probes[family].mapped_port;
        address_copy(t->mapped_text[family], t->probes[family].mapped_ip);
    }
    int adopt = primary_family(c);
    if (!t->probes[adopt].mapped_port) {
        int other = adopt == OP_FAM_V4 ? OP_FAM_V6 : OP_FAM_V4;
        if (t->probes[other].mapped_port)
            adopt = other;
    }
    t->family = adopt;
    t->local_port = t->probes[adopt].local_port;
    t->mapped_port = t->probes[adopt].mapped_port;
    address_copy(t->mapped_ip, t->probes[adopt].mapped_ip);
    if (adopt == OP_FAM_V4 && t->transport == FASTP2P_TRANSPORT_QUIC && !t->lan) {
        /* The same lesson as the TCP branch below, for UDP: the peer keeps sending to the
         * port we advertised, so a fresh socket every round moves the mapping and its
         * packets arrive at a port the NAT no longer forwards. A cone mapping is
         * destination-independent, which makes pinning the local port enough. */
        int port_preserved = t->local_port >= 1024u && t->mapped_port == t->local_port;
        int stable = c->nat[adopt].type == NAT_CONE ||
                     nat_filter_level(&c->udp_filter, now) >= 6 ||
                     port_preserved;
        char note[176];
        if (stable) {
            if (t->probes[adopt].fd >= 0 && t->local_port != c->public_port)
                punch_port_note(c, t->peer, t->local_port);
            snprintf(note, sizeof(note), "UDP punch local port %u (mapping %u: keeping it, mapping is stable)",
                     (unsigned)t->local_port, (unsigned)t->mapped_port);
        } else {
            punch_port_forget(c, t->peer);
            snprintf(note, sizeof(note), "UDP punch local port %u (mapping %u: moves, rotating next round)",
                     (unsigned)t->local_port, (unsigned)t->mapped_port);
        }
        emit(c, FASTP2P_EVENT_TUNNEL, t->id, 0, note);
    }
    if (adopt == OP_FAM_V4 && t->transport == FASTP2P_TRANSPORT_TCP && !t->lan) {
        /* A destination-independent mapping keeps the external port for a given local
         * port, so pinning the local port is what keeps the advertised port valid across
         * rounds - even when the external port differs from the local one: a cone NAT
         * that rewrites the port still rewrites it the same way every time. Rotating in
         * that case published a new port every round while the peer kept dialling the one
         * it was told, which is the "listener down" loop.
         *
         * Only a mapping that moves per destination has to rotate: there the external
         * port depends on where the packet goes, so no single port can be pinned. */
        int preserving = punch_port_worth_keeping(t->mapped_port, t->local_port);
        int stable = c->tcp_nat.family[adopt].type == FP_NAT_STABLE;
        int keeping = punch_port_keep(t->mapped_port, t->local_port, stable);
        if (c->tcp_nat.family[adopt].type == FP_NAT_DEPENDENT) {
            ++c->tcp_preserve_seen;
            if (preserving)
                ++c->tcp_preserve_hits;
        }
        char note[176];
        snprintf(note, sizeof(note), "TCP punch local port %u (mapping %u: %s)",
                 (unsigned)t->local_port, (unsigned)t->mapped_port,
                 preserving ? "port-preserving, keeping it"
                            : keeping ? "mapping stable, keeping the local port"
                                      : "moves, rotating next round");
        emit(c, FASTP2P_EVENT_TUNNEL, t->id, 0, note);
        if (keeping)
            punch_port_note(c, t->peer, t->local_port);
        else
            punch_port_forget(c, t->peer);
    }
    if (adopt == OP_FAM_V4 && !t->lan && !t->relay_wait && t->tcp_punch_immediate &&
        (t->initiator || t->peer_tcp_mapping) && (c->gateway_tcp_probe_v2 || c->gateway_tcp_probe_v3)) {
        op_addr source, mapped, bind_address;
        if (!op_addr_socketname(t->probes[adopt].fd, &source) &&
            !op_addr_from_text(&bind_address, source_text(c, adopt), 0) &&
            op_addr_equal(&source, &bind_address) &&
            !op_addr_from_text(&mapped, t->mapped_ip, t->mapped_port)) {
            if (c->tcp_nat.family[adopt].type == FP_NAT_DEPENDENT) {
                /* Prefer fresh parallel per-blade sampling when the NAT uses multiple
                 * public IP blades, or parallel multi-subpool sampling when a single-IP
                 * CGNAT hashes destinations across 2..5 sequential port sub-pools;
                 * otherwise run sequential allocation-step sampling. */
                t->tcp_sample_blades = 0;
                t->tcp_sample_subpools = 0;
                t->tcp_sample_alloc = 0;
                t->tcp_sample = fp_tcp_blade_sample_start(&c->tcp_nat.family[adopt], TCP_POOL_ADDR_MAX);
                if (t->tcp_sample) {
                    t->tcp_sample_blades = 1;
                } else {
                    t->tcp_sample = fp_tcp_subpool_sample_start(&c->tcp_nat.family[adopt],
                                                                &c->gateway_addr[adopt]);
                    if (t->tcp_sample) {
                        t->tcp_sample_subpools = 1;
                    } else {
                        t->tcp_sample = fp_tcp_alloc_sample_start(&c->gateway_addr[adopt], TCP_ALLOC_SAMPLES);
                        t->tcp_sample_alloc = t->tcp_sample != NULL;
                    }
                }
            } else {
                t->tcp_sample = fp_tcp_punch_sample_start(&c->tcp_nat.family[adopt], &source, &mapped);
                t->tcp_sample_alloc = 0;
                t->tcp_sample_blades = 0;
                t->tcp_sample_subpools = 0;
            }
        }
        if (t->tcp_sample) {
            t->state = T_TCP_SAMPLE;
            t->deadline = now + (t->tcp_sample_blades ? TCP_BLADE_SAMPLE_DEADLINE_MS * MS
                                 : t->tcp_sample_subpools ? TCP_SUBPOOL_SAMPLE_DEADLINE_MS * MS
                                 : t->tcp_sample_alloc ? 2600 * MS : 2 * NS);
            return 0;
        }
    }
    if (adopt == OP_FAM_V4 && t->transport == FASTP2P_TRANSPORT_QUIC && !t->lan &&
        !t->relay_wait && !strcmp(t->mode, "udppunch") &&
        sym_window_kind(c->nat[OP_FAM_V4].type) > 0 &&
        udp_blade_sample_start(c, t, now))
        return 0;
    probe_complete(c, index);
    return 1;
}
static uint16_t tcp_predict_next_port(unsigned mapping, uint16_t last_port, int step) {
    if (!last_port)
        return 0;
    int delta = step ? step : mapping == FP_TCP_MAP_INCREMENT ? 1
                               : mapping == FP_TCP_MAP_DECREMENT ? -1 : 0;
    if (!delta)
        return 0;
    int port = (int)last_port + delta;
    if (port < 1 || port > 65535)
        return 0;
    return (uint16_t)port;
}
/* Tell the peer what this side knows about its own TCP mapping. The per-tunnel
 * sample wins when it produced one; otherwise the client-wide classification is
 * published. That second path matters for a responder: it never samples (the gate
 * below needs an initiator or a peer that already published), so without it a
 * stable endpoint stays silent and the peer walks its neighbour ports for nothing. */
/* --- Mapping pools ---------------------------------------------------------
 * A destination-dependent mapping is not one port but a small set of them: carriers
 * allocate out of a pool. These helpers turn the samples a host took into the pool a peer
 * could aim at, and enumerate that pool for the spray. Everything is derived from the
 * data - no block size, address count or port range is assumed. */
/* The pool's sources, in order: the catalog first, because that is the measurement - one probe
 * per witness, so it holds every address the carrier published this host on - and then the
 * per-tunnel sample, which only adds its own view: for one destination that is exactly one
 * address, and using it alone is how a six-address CGNAT pool was published as one address. */
static unsigned tcp_pool_collect(const fp_tcp_family *catalog, const fp_tcp_family *sample,
                                 op_addr *out) {
    const fp_tcp_family *sources[2] = {catalog, sample};
    unsigned n = 0;
    for (unsigned s = 0; s < 2; ++s) {
        const fp_tcp_family *f = sources[s];
        if (!f)
            continue;
        for (unsigned i = 0; i < f->samples && i < FP_TCP_PROBE_MAX && n < FP_TCP_PROBE_MAX; ++i)
            if (f->mapped[i].len)
                out[n++] = f->mapped[i];
    }
    return n;
}
/* Distinct addresses, first appearance kept. Address-only comparison, so six samples over three
 * addresses are published as three. */
static unsigned tcp_pool_addrs_from(const op_addr *mapped, unsigned n, op_addr *out, unsigned max) {
    unsigned count = 0;
    for (unsigned i = 0; i < n; ++i) {
        const op_addr *m = &mapped[i];
        if (!m->len)
            continue;
        unsigned k;
        for (k = 0; k < count; ++k)
            if (op_addr_equal(&out[k], m))
                break;
        if (k == count && count < max)
            out[count++] = *m;
    }
    return count;
}
/* The port intervals the observations cluster into: sorted ports whose neighbours are no
 * more than TCP_POOL_GAP apart belong together, padded by TCP_POOL_PAD on both sides
 * because the next allocation can land beside the sampled one. */
static unsigned tcp_pool_spans_from(const op_addr *mapped, unsigned n, uint16_t *lo, uint16_t *hi,
                                    unsigned max) {
    uint16_t ports[FP_TCP_PROBE_MAX * 2 + 1];
    unsigned count_in = 0;
    for (unsigned i = 0; i < n && count_in < FP_TCP_PROBE_MAX * 2 + 1; ++i)
        if (mapped[i].len)
            ports[count_in++] = op_addr_port(&mapped[i]);
    n = count_in;
    for (unsigned i = 1; i < n; ++i) {
        uint16_t value = ports[i];
        unsigned j = i;
        while (j && ports[j - 1] > value) {
            ports[j] = ports[j - 1];
            --j;
        }
        ports[j] = value;
    }
    unsigned count = 0;
    for (unsigned i = 0; i < n;) {
        unsigned low = ports[i], high = low;
        unsigned j = i + 1;
        while (j < n && (unsigned)ports[j] - high <= TCP_POOL_GAP) {
            high = ports[j];
            ++j;
        }
        if (count < max) {
            lo[count] = (uint16_t)(low > TCP_POOL_PAD ? low - TCP_POOL_PAD : 1);
            hi[count] = (uint16_t)(high + TCP_POOL_PAD > 65535 ? 65535 : high + TCP_POOL_PAD);
            ++count;
        }
        i = j;
    }
    return count;
}
#define TCP_DUAL_QUEUE_CLUSTER_SPAN 128u
#define TCP_DUAL_QUEUE_FWD_PAD 96u
#define TCP_DUAL_QUEUE_BACK_PAD 8u
/* Detect single-IP dual-queue (or single-queue) active linear CGNAT allocators
 * from chronological fresh samples (n >= 3). Groups samples into compact clusters
 * (diameter <= 128); when 1..2 clusters cover all samples and at least one cluster
 * has >= 2 distinct ports moving monotonically, emits forward-padded active spans
 * ordered by most-recently-seen cluster first. Returns 0 if pattern does not match. */
static unsigned tcp_pool_dual_queue_spans(const op_addr *mapped, unsigned n, uint16_t *lo,
                                          uint16_t *hi, unsigned max) {
    if (!mapped || n < 3 || !lo || !hi || !max)
        return 0;
    struct {
        uint16_t lo, hi, last;
        unsigned count, inc, dec, last_idx;
    } cl[DQ_QUEUE_MAX];
    memset(cl, 0, sizeof(cl));
    unsigned ccount = 0;
    unsigned valid = 0;
    op_addr first_ip = {0};
    for (unsigned i = 0; i < n && i <= FP_TCP_PROBE_MAX; ++i) {
        uint16_t p = op_addr_port(&mapped[i]);
        if (!mapped[i].len || !p)
            continue;
        if (!first_ip.len)
            first_ip = mapped[i];
        else if (!op_addr_equal(&mapped[i], &first_ip))
            return 0;
        ++valid;
        int placed = -1;
        for (unsigned c = 0; c < ccount; ++c) {
            uint16_t nlo = p < cl[c].lo ? p : cl[c].lo;
            uint16_t nhi = p > cl[c].hi ? p : cl[c].hi;
            if ((unsigned)(nhi - nlo) <= TCP_DUAL_QUEUE_CLUSTER_SPAN) {
                if (p > cl[c].last)
                    ++cl[c].inc;
                else if (p < cl[c].last)
                    ++cl[c].dec;
                cl[c].lo = nlo;
                cl[c].hi = nhi;
                cl[c].last = p;
                ++cl[c].count;
                cl[c].last_idx = i;
                placed = (int)c;
                break;
            }
        }
        if (placed < 0) {
            if (ccount >= DQ_QUEUE_MAX)
                return 0;
            cl[ccount].lo = cl[ccount].hi = cl[ccount].last = p;
            cl[ccount].count = 1;
            cl[ccount].last_idx = i;
            ++ccount;
        }
    }
    if (valid < 3 || ccount == 0)
        return 0;
    int global_dir = 0;
    unsigned monotone_clusters = 0;
    for (unsigned c = 0; c < ccount; ++c) {
        if (cl[c].inc && cl[c].dec)
            return 0; /* oscillating noise inside a cluster */
        if (cl[c].inc) {
            if (global_dir < 0)
                return 0;
            global_dir = 1;
            ++monotone_clusters;
        } else if (cl[c].dec) {
            if (global_dir > 0)
                return 0;
            global_dir = -1;
            ++monotone_clusters;
        }
    }
    if (!monotone_clusters || !global_dir)
        return 0;
    unsigned order[DQ_QUEUE_MAX];
    for (unsigned k = 0; k < ccount; ++k)
        order[k] = k;
    for (unsigned k = 1; k < ccount; ++k) {
        unsigned v = order[k];
        unsigned j = k;
        while (j > 0 && cl[order[j - 1]].last_idx < cl[v].last_idx) {
            order[j] = order[j - 1];
            --j;
        }
        order[j] = v;
    }
    unsigned out = 0;
    for (unsigned k = 0; k < ccount && out < max; ++k) {
        unsigned c = order[k];
        unsigned pad_lo = global_dir > 0 ? TCP_DUAL_QUEUE_BACK_PAD : TCP_DUAL_QUEUE_FWD_PAD;
        unsigned pad_hi = global_dir > 0 ? TCP_DUAL_QUEUE_FWD_PAD : TCP_DUAL_QUEUE_BACK_PAD;
        lo[out] = (uint16_t)(cl[c].lo > pad_lo ? cl[c].lo - pad_lo : 1);
        hi[out] = (uint16_t)((unsigned)cl[c].hi + pad_hi > 65535u ? 65535u : (unsigned)cl[c].hi + pad_hi);
        ++out;
    }
    return out;
}
static unsigned tcp_pool_dual_queue_rate(const fp_tcp_family *sample, uint64_t now, int *dir_out) {
    if (dir_out)
        *dir_out = 0;
    if (!sample || sample->samples < 3)
        return 0;
    struct {
        uint16_t lo, hi, last;
        unsigned count, inc, dec, first_idx, last_idx;
    } cl[DQ_QUEUE_MAX];
    memset(cl, 0, sizeof(cl));
    unsigned ccount = 0;
    unsigned valid = 0;
    op_addr first_ip = {0};
    for (unsigned i = 0; i < sample->samples && i < FP_TCP_PROBE_MAX; ++i) {
        uint16_t p = op_addr_port(&sample->mapped[i]);
        if (!sample->mapped[i].len || !p)
            continue;
        if (!first_ip.len)
            first_ip = sample->mapped[i];
        else if (!op_addr_equal(&sample->mapped[i], &first_ip))
            return 0;
        ++valid;
        int placed = -1;
        for (unsigned c = 0; c < ccount; ++c) {
            uint16_t nlo = p < cl[c].lo ? p : cl[c].lo;
            uint16_t nhi = p > cl[c].hi ? p : cl[c].hi;
            if ((unsigned)(nhi - nlo) <= TCP_DUAL_QUEUE_CLUSTER_SPAN) {
                if (p > cl[c].last)
                    ++cl[c].inc;
                else if (p < cl[c].last)
                    ++cl[c].dec;
                cl[c].lo = nlo;
                cl[c].hi = nhi;
                cl[c].last = p;
                ++cl[c].count;
                cl[c].last_idx = i;
                placed = (int)c;
                break;
            }
        }
        if (placed < 0) {
            if (ccount >= DQ_QUEUE_MAX)
                return 0;
            cl[ccount].lo = cl[ccount].hi = cl[ccount].last = p;
            cl[ccount].count = 1;
            cl[ccount].first_idx = cl[ccount].last_idx = i;
            ++ccount;
        }
    }
    if (valid < 3 || ccount == 0)
        return 0;
    int global_dir = 0;
    unsigned monotone_clusters = 0;
    for (unsigned c = 0; c < ccount; ++c) {
        if (cl[c].inc && cl[c].dec)
            return 0;
        if (cl[c].inc) {
            if (global_dir < 0)
                return 0;
            global_dir = 1;
            ++monotone_clusters;
        } else if (cl[c].dec) {
            if (global_dir > 0)
                return 0;
            global_dir = -1;
            ++monotone_clusters;
        }
    }
    if (!monotone_clusters || !global_dir)
        return 0;
    if (dir_out)
        *dir_out = global_dir;
    if (!sample->started_at || valid < 2)
        return 0;
    uint64_t end_at = sample->last_sample_at ? sample->last_sample_at : now;
    if (end_at <= sample->started_at)
        return 0;
    uint64_t dt_ns = end_at - sample->started_at;
    if (dt_ns < 100 * MS)
        return 0;
    unsigned best_rate = 0;
    for (unsigned c = 0; c < ccount; ++c) {
        if (cl[c].count < 2 || cl[c].last_idx <= cl[c].first_idx)
            continue;
        unsigned span = (unsigned)(cl[c].hi - cl[c].lo);
        unsigned diff = span > (cl[c].count - 1u) ? span - (cl[c].count - 1u) : 0;
        uint64_t frac_ns = (uint64_t)((double)dt_ns *
                                      (double)(cl[c].last_idx - cl[c].first_idx) /
                                      (double)(valid - 1u));
        if (frac_ns < 20 * MS)
            continue;
        unsigned rate_c = (unsigned)((double)diff * (double)NS / (double)frac_ns + 0.5);
        if (rate_c > best_rate)
            best_rate = rate_c;
    }
    return best_rate > TCP_DRIFT_RATE_MAX ? TCP_DRIFT_RATE_MAX : best_rate;
}
/* One source's view, for the tests and for callers that have a single family at hand. */
static unsigned tcp_pool_addrs(const fp_tcp_family *f, op_addr *out, unsigned max) {
    op_addr mapped[FP_TCP_PROBE_MAX];
    unsigned n = f ? tcp_pool_collect(f, NULL, mapped) : 0;
    return tcp_pool_addrs_from(mapped, n, out, max);
}
static unsigned tcp_pool_spans(const fp_tcp_family *f, uint16_t *lo, uint16_t *hi, unsigned max) {
    op_addr mapped[FP_TCP_PROBE_MAX];
    unsigned n = f ? tcp_pool_collect(f, NULL, mapped) : 0;
    return tcp_pool_spans_from(mapped, n, lo, hi, max);
}
static int tcp_catalog_per_dest_hashed(const fp_tcp_family *f) {
    if (!f || f->type != FP_NAT_DEPENDENT || f->samples < 7 || f->destinations < 5)
        return 0;
    uint16_t ports[FP_TCP_PROBE_MAX];
    unsigned n = 0;
    op_addr first_ip = {0};
    unsigned limit = f->samples < FP_TCP_PROBE_MAX ? f->samples : FP_TCP_PROBE_MAX;
    for (unsigned i = 0; i < limit; ++i) {
        uint16_t p = op_addr_port(&f->mapped[i]);
        if (!f->mapped[i].len || !p)
            continue;
        if (!first_ip.len)
            first_ip = f->mapped[i];
        else if (!op_addr_equal(&f->mapped[i], &first_ip))
            return 0;
        ports[n++] = p;
    }
    if (n < 7)
        return 0;
    for (unsigned i = 1; i < n; ++i) {
        uint16_t v = ports[i];
        unsigned j = i;
        while (j > 0 && ports[j - 1] > v) {
            ports[j] = ports[j - 1];
            --j;
        }
        ports[j] = v;
    }
    /* A 2-engine carrier CGNAT on [1024..32767] (e.g. 58.220.188.10) spans <= 31743
     * ports and forms at most 2-3 clusters even on wraparound, whereas an RFC 6056
     * per-destination hashed CGNAT (e.g. 111.55.209.206) scatters 7+ witnesses across
     * > 32768 ports in >= 5 wide clusters. */
    if ((unsigned)ports[n - 1] - (unsigned)ports[0] <= 32768u)
        return 0;
    unsigned clusters = 1;
    for (unsigned i = 1; i < n; ++i) {
        if ((unsigned)ports[i] - (unsigned)ports[i - 1] > 3500u)
            ++clusters;
    }
    return clusters >= 5u;
}
static int tcp_catalog_inferred_step(const fp_tcp_family *f) {
    if (!f || f->type != FP_NAT_DEPENDENT || f->samples < 3 || tcp_catalog_per_dest_hashed(f))
        return 0;
    uint16_t ports[FP_TCP_PROBE_MAX];
    unsigned count = 0;
    op_addr first_ip = {0};
    unsigned limit = f->samples < FP_TCP_PROBE_MAX ? f->samples : FP_TCP_PROBE_MAX;
    for (unsigned i = 0; i < limit; ++i) {
        uint16_t port = op_addr_port(&f->mapped[i]);
        if (!f->mapped[i].len || !port)
            continue;
        if (!first_ip.len)
            first_ip = f->mapped[i];
        else if (!op_addr_equal(&f->mapped[i], &first_ip))
            return 0;
        ports[count++] = port;
    }
    if (count < 3)
        return 0;
    fp_tcp_port_model model;
    if (fp_tcp_classify_ports(ports, count, f->addr_only_dep, &model))
        return 0;
    if ((model.kind == FP_TCP_MAP_INCREMENT || model.kind == FP_TCP_MAP_DECREMENT ||
         model.kind == FP_TCP_MAP_DRIFT) &&
        model.step != 0)
        return model.step;
    return 0;
}
static unsigned tcp_pool_collect_with_mapped(const fp_tcp_family *catalog, const fp_tcp_family *sample,
                                             const char *mapped_ip, uint16_t mapped_port,
                                             op_addr *out, unsigned max) {
    const fp_tcp_family *sources[2] = {catalog, sample};
    unsigned n = 0;
    for (unsigned s = 0; s < 2; ++s) {
        const fp_tcp_family *f = sources[s];
        if (!f)
            continue;
        for (unsigned i = 0; i < f->samples && i < FP_TCP_PROBE_MAX && n < max; ++i)
            if (f->mapped[i].len)
                out[n++] = f->mapped[i];
    }
    if (mapped_ip && *mapped_ip && mapped_port && n < max) {
        op_addr cur;
        if (!op_addr_from_text(&cur, mapped_ip, mapped_port))
            out[n++] = cur;
    }
    return n;
}
static uint16_t tcp_port_wrap_add(uint16_t base, int32_t delta);
static uint16_t udp_port_half_wrap_add(uint16_t base, int32_t delta);
static uint16_t half_card_wrap_add(uint16_t base, int32_t delta);
static uint16_t tcp_port_fwd_diff(uint16_t newer, uint16_t older);
static uint16_t tcp_dq_project_port(uint16_t base, int32_t delta, int half_range) {
    if (half_range == 2)
        return half_card_wrap_add(base, delta);
    return half_range ? udp_port_half_wrap_add(base, delta) : tcp_port_wrap_add(base, delta);
}
static uint16_t tcp_dq_min_dist(uint16_t a, uint16_t b, int half_range) {
    if ((half_range == 1 || half_range == 2) &&
        a >= 1024u && a < 32768u && b >= 1024u && b < 32768u) {
        uint32_t span = 31744u;
        uint32_t da = ((uint32_t)a + span - (uint32_t)b) % span;
        uint32_t db = span - da;
        return (uint16_t)(da < db ? da : db);
    }
    if (half_range == 2 && a >= 32768u && b >= 32768u) {
        uint32_t span = 32768u;
        uint32_t da = ((uint32_t)a + span - (uint32_t)b) % span;
        uint32_t db = span - da;
        return (uint16_t)(da < db ? da : db);
    }
    if (half_range == 2 && ((a < 32768u) != (b < 32768u)))
        return 32768u;
    uint16_t d1 = tcp_port_fwd_diff(a, b);
    uint16_t d2 = tcp_port_fwd_diff(b, a);
    return d1 < d2 ? d1 : d2;
}
static void tcp_dq_remember_and_fill(fastp2p_client *c, tunnel *t, uint64_t now) {
    if (!c || !t || t->pool_addr_count != 1 || !t->mapped_ip[0] || !t->pool_span_count)
        return;
    unsigned self_syns_prev = c->tcp_prev_self_syns;
    c->tcp_prev_self_syns = 0;
    if (strcmp(c->tcp_dq_ip, t->mapped_ip)) {
        memset(c->tcp_dq_port, 0, sizeof(c->tcp_dq_port));
        memset(c->tcp_dq_at, 0, sizeof(c->tcp_dq_at));
        c->tcp_dq_rate = 0;
        c->tcp_dq_half = 1;
        self_syns_prev = 0;
        snprintf(c->tcp_dq_ip, sizeof(c->tcp_dq_ip), "%s", t->mapped_ip);
    }
    int has_lo_card = 0, has_hi_card = 0;
    for (unsigned s = 0; s < t->pool_span_count; ++s) {
        if (t->pool_lo[s] < 32768u)
            has_lo_card = 1;
        if (t->pool_hi[s] >= 33000u)
            has_hi_card = 1;
    }
    if (has_hi_card)
        c->tcp_dq_half = (has_lo_card && t->pool_span_count >= 3u) ? 2 : 0;
    if (t->tcp_rate > 0)
        c->tcp_dq_rate = c->tcp_dq_rate ? (c->tcp_dq_rate + t->tcp_rate) / 2u : t->tcp_rate;
    unsigned eff_rate = c->tcp_dq_rate ? c->tcp_dq_rate : 68u;
    int dir = t->pool_dir != 0 ? (t->pool_dir > 0 ? 1 : -1) : 1;
    const fp_tcp_family *cat = &c->tcp_nat.family[OP_FAM_V4];
    if (cat->collected && cat->samples >= 3 && cat->measured_at &&
        now >= cat->measured_at && now - cat->measured_at <= 90 * NS &&
        !tcp_catalog_per_dest_hashed(cat)) {
        op_addr want_ip = {0};
        if (!op_addr_from_text(&want_ip, t->mapped_ip, 0)) {
            for (unsigned i = 0; i < cat->samples && i < FP_TCP_PROBE_MAX; ++i) {
                if (!cat->mapped[i].len || !same_host(&cat->mapped[i], &want_ip))
                    continue;
                uint16_t cp = op_addr_port(&cat->mapped[i]);
                if (cp < 1024u)
                    continue;
                if (cp >= 33000u && c->tcp_dq_half == 1)
                    c->tcp_dq_half = has_lo_card ? 2 : 0;
                int hit = -1;
                for (unsigned k = 0; k < DQ_QUEUE_MAX; ++k) {
                    if (!c->tcp_dq_port[k] || !c->tcp_dq_at[k] || now < c->tcp_dq_at[k] ||
                        now - c->tcp_dq_at[k] > 90 * NS)
                        continue;
                    double dt_k = (double)((int64_t)cat->measured_at - (int64_t)c->tcp_dq_at[k]) / (double)NS;
                    uint16_t proj = tcp_dq_project_port(c->tcp_dq_port[k],
                                                        dir * (int32_t)((double)eff_rate * dt_k),
                                                        c->tcp_dq_half);
                    if (tcp_dq_min_dist(cp, proj, c->tcp_dq_half) <= 3072u) {
                        hit = (int)k;
                        break;
                    }
                }
                if (hit < 0) {
                    for (unsigned k = 0; k < DQ_QUEUE_MAX; ++k) {
                        if (!c->tcp_dq_port[k] || (now > c->tcp_dq_at[k] && now - c->tcp_dq_at[k] > 90 * NS)) {
                            c->tcp_dq_port[k] = cp;
                            c->tcp_dq_at[k] = cat->measured_at;
                            break;
                        }
                    }
                }
            }
        }
    }
    unsigned known_queues = t->pool_span_count;
    if (!known_queues)
        known_queues = 1u;
    for (unsigned s = 0; s < t->pool_span_count && s < DQ_QUEUE_MAX; ++s) {
        uint16_t tip = dir > 0
                           ? (t->pool_hi[s] > TCP_DUAL_QUEUE_FWD_PAD
                                  ? (uint16_t)(t->pool_hi[s] - TCP_DUAL_QUEUE_FWD_PAD)
                                  : t->pool_hi[s])
                           : ((unsigned)t->pool_lo[s] + TCP_DUAL_QUEUE_FWD_PAD <= 65535u
                                  ? (uint16_t)(t->pool_lo[s] + TCP_DUAL_QUEUE_FWD_PAD)
                                  : t->pool_lo[s]);
        if (tip < 1024u)
            continue;
        int match = -1;
        for (unsigned k = 0; k < DQ_QUEUE_MAX; ++k) {
            if (!c->tcp_dq_port[k] || !c->tcp_dq_at[k] || now < c->tcp_dq_at[k] ||
                now - c->tcp_dq_at[k] > 90 * NS)
                continue;
            double dt_s = (double)(now - c->tcp_dq_at[k]) / (double)NS;
            int32_t drift = dir * (int32_t)((double)eff_rate * dt_s + 0.5);
            uint16_t proj = tcp_dq_project_port(c->tcp_dq_port[k], drift, c->tcp_dq_half);
            if (tcp_dq_min_dist(tip, proj, c->tcp_dq_half) <= 3072u) {
                match = (int)k;
                if (dt_s >= 2.0 && !t->tcp_rate) {
                    uint16_t fwd = (c->tcp_dq_half && tip < 32768u && c->tcp_dq_port[k] < 32768u)
                                       ? (uint16_t)(((uint32_t)tip + 31744u - c->tcp_dq_port[k]) % 31744u)
                                   : (c->tcp_dq_half == 2 && tip >= 32768u && c->tcp_dq_port[k] >= 32768u)
                                       ? (uint16_t)(((uint32_t)tip + 32768u - c->tcp_dq_port[k]) % 32768u)
                                       : (dir > 0 ? tcp_port_fwd_diff(tip, c->tcp_dq_port[k])
                                                  : tcp_port_fwd_diff(c->tcp_dq_port[k], tip));
                    unsigned self_q = c->tcp_nat.family[OP_FAM_V4].addr_only_dep
                                          ? 0u
                                          : (self_syns_prev / (known_queues > 2u ? 2u : known_queues));
                    unsigned net = (c->tcp_dq_half == 2 && self_q > 512u &&
                                    fwd < self_q && fwd >= 64u && fwd <= 6144u)
                                       ? (unsigned)fwd
                                       : (fwd > self_q ? (unsigned)fwd - self_q : 0u);
                    if (net > 0u && net <= 8192u) {
                        unsigned r = (unsigned)((double)net / dt_s + 0.5);
                        if (r > 0u && r <= TCP_DRIFT_RATE_MAX)
                            c->tcp_dq_rate = c->tcp_dq_rate ? (c->tcp_dq_rate + r) / 2u : r;
                    }
                }
                break;
            }
        }
        if (match < 0) {
            unsigned oldest = 0;
            for (unsigned k = 0; k < DQ_QUEUE_MAX; ++k) {
                if (!c->tcp_dq_port[k] || (now > c->tcp_dq_at[k] && now - c->tcp_dq_at[k] > 90 * NS)) {
                    match = (int)k;
                    break;
                }
                if (c->tcp_dq_at[k] < c->tcp_dq_at[oldest])
                    oldest = k;
            }
            if (match < 0)
                match = (int)oldest;
        }
        c->tcp_dq_port[match] = tip;
        c->tcp_dq_at[match] = now;
    }
    if (t->pool_span_count < TCP_POOL_SPAN_MAX) {
        for (unsigned k = 0; k < DQ_QUEUE_MAX && t->pool_span_count < TCP_POOL_SPAN_MAX; ++k) {
            if (!c->tcp_dq_port[k] || !c->tcp_dq_at[k] || now <= c->tcp_dq_at[k] ||
                now - c->tcp_dq_at[k] > 90 * NS)
                continue;
            double dt_s = (double)(now - c->tcp_dq_at[k]) / (double)NS;
            unsigned r = c->tcp_dq_rate ? c->tcp_dq_rate : 68u;
            uint16_t proj = tcp_dq_project_port(c->tcp_dq_port[k],
                                                dir * (int32_t)((double)r * dt_s + 0.5),
                                                c->tcp_dq_half);
            int covered = 0;
            for (unsigned s = 0; s < t->pool_span_count; ++s) {
                uint16_t cur_mid = (uint16_t)(((unsigned)t->pool_lo[s] + (unsigned)t->pool_hi[s]) / 2u);
                if (tcp_dq_min_dist(proj, cur_mid, c->tcp_dq_half) <= 2048u) {
                    covered = 1;
                    break;
                }
            }
            if (!covered) {
                unsigned pad_lo = dir > 0 ? TCP_DUAL_QUEUE_BACK_PAD : TCP_DUAL_QUEUE_FWD_PAD;
                unsigned pad_hi = dir > 0 ? TCP_DUAL_QUEUE_FWD_PAD : TCP_DUAL_QUEUE_BACK_PAD;
                unsigned slot = t->pool_span_count++;
                t->pool_lo[slot] = proj > pad_lo ? (uint16_t)(proj - pad_lo) : 1024u;
                t->pool_hi[slot] = (unsigned)proj + pad_hi <= 65535u ? (uint16_t)((unsigned)proj + pad_hi)
                                                                     : 65535u;
                if (!t->pool_dir)
                    t->pool_dir = dir;
                if (!t->tcp_rate && c->tcp_dq_rate > 0)
                    t->tcp_rate = c->tcp_dq_rate;
                if (t->tcp_step != 0) {
                    t->tcp_step = 0;
                    t->tcp_step_strict = 0;
                    t->tcp_mapping = FP_TCP_MAP_NONE;
                }
            }
        }
    }
}
static void tcp_pool_prioritize_port(uint16_t *lo, uint16_t *hi, unsigned count, uint16_t port) {
    if (!port || count <= 1)
        return;
    for (unsigned i = 0; i < count; ++i) {
        if (lo[i] <= port && port <= hi[i]) {
            if (i == 0)
                return;
            uint16_t cur_lo = lo[i], cur_hi = hi[i];
            for (unsigned j = i; j > 0; --j) {
                lo[j] = lo[j - 1];
                hi[j] = hi[j - 1];
            }
            lo[0] = cur_lo;
            hi[0] = cur_hi;
            return;
        }
    }
}
static uint16_t udp_dq_remember_and_alt(fastp2p_client *c, tunnel *t, int rate_up,
                                        uint64_t now, unsigned self_pkts_prev,
                                        int *dual_seq_out) {
    if (dual_seq_out)
        *dual_seq_out = 0;
    if (!c || !t || t->mapped_port < 1024u || c->nat[OP_FAM_V4].addr_dep == 1)
        return 0;
    const char *mip = t->mapped_ip[0] ? t->mapped_ip
                    : t->mapped_text[OP_FAM_V4][0] ? t->mapped_text[OP_FAM_V4]
                                                   : c->ip[OP_FAM_V4];
    if (mip && mip[0] && strcmp(c->udp_dq_ip, mip)) {
        memset(c->udp_dq_port, 0, sizeof(c->udp_dq_port));
        memset(c->udp_dq_at, 0, sizeof(c->udp_dq_at));
        c->udp_dq_rate = 0;
        c->udp_dq_half = 1;
        snprintf(c->udp_dq_ip, sizeof(c->udp_dq_ip), "%s", mip);
    } else if (!c->udp_dq_ip[0] && !c->udp_dq_port[0] && !c->udp_dq_port[1]) {
        c->udp_dq_half = 1;
    }
    if (t->mapped_port >= 33000u && c->udp_dq_half == 1)
        c->udp_dq_half = c->udp_multi_pool_seq ? 2 : 0;
    const nat_probe *p = &t->probes[OP_FAM_V4];
    uint16_t obs[UDP_MAPPING_SAMPLES + UDP_AUX_PROBES];
    unsigned n_obs = 0, n_primary = 0;
    uint32_t ip0 = p->udp_ips[0];
    for (int i = 0; i < UDP_MAPPING_SAMPLES; ++i) {
        if (!p->udp_ports[i] || p->udp_ports[i] < 1024u)
            continue;
        if (ip0 && p->udp_ips[i] && p->udp_ips[i] != ip0)
            return 0;
        if (p->udp_ports[i] >= 33000u && c->udp_dq_half == 1)
            c->udp_dq_half = c->udp_multi_pool_seq ? 2 : 0;
        obs[n_obs++] = p->udp_ports[i];
        ++n_primary;
    }
    for (int k = 0; k < UDP_AUX_PROBES; ++k) {
        if (!p->udp_aux_ports[k] || p->udp_aux_ports[k] < 1024u)
            continue;
        if (ip0 && p->udp_aux_ips[k] && p->udp_aux_ips[k] != ip0)
            return 0;
        if (p->udp_aux_ports[k] >= 33000u && c->udp_dq_half == 1)
            c->udp_dq_half = c->udp_multi_pool_seq ? 2 : 0;
        obs[n_obs++] = p->udp_aux_ports[k];
    }
    uint16_t cl_tip[DQ_QUEUE_MAX] = {0};
    uint16_t cl_first[DQ_QUEUE_MAX] = {0};
    unsigned cl_cnt[DQ_QUEUE_MAX] = {0};
    unsigned n_cl = 0;
    int has_seq_pair = 0;
    int has_adm_repeat = 0;
    int dir = rate_up ? 1 : -1;
    for (unsigned i = 0; i < n_obs; ++i) {
        uint16_t v = obs[i];
        int found = -1;
        for (unsigned k = 0; k < n_cl; ++k) {
            if (tcp_dq_min_dist(v, cl_tip[k], c->udp_dq_half) <= SYM_WINDOW_MAX) {
                found = (int)k;
                break;
            }
        }
        if (found < 0) {
            if (n_cl >= DQ_QUEUE_MAX)
                return 0;
            cl_tip[n_cl] = v;
            cl_first[n_cl] = v;
            cl_cnt[n_cl] = 1u;
            ++n_cl;
        } else {
            if (v != cl_first[found])
                has_seq_pair = 1;
            else if (i < n_primary)
                has_adm_repeat = 1;
            uint16_t fwd = dir > 0 ? tcp_port_fwd_diff(v, cl_tip[found])
                                   : tcp_port_fwd_diff(cl_tip[found], v);
            if (fwd > 0u && fwd <= SYM_WINDOW_MAX)
                cl_tip[found] = v;
            ++cl_cnt[found];
        }
    }
    int prior_dq = (c->udp_dq_port[0] != 0 && c->udp_dq_port[1] != 0);
    int probe_is_seq = 0;
    if (n_obs >= 3u)
        probe_is_seq = (has_seq_pair && n_cl <= DQ_QUEUE_MAX) ||
                       (has_adm_repeat && prior_dq && n_cl <= DQ_QUEUE_MAX) ||
                       ((c->nat[OP_FAM_V4].udp_addr_only == 1 || c->udp_multi_pool_seq) &&
                        (has_adm_repeat || prior_dq));
    else if (n_obs > 0u)
        probe_is_seq = ((c->nat[OP_FAM_V4].udp_addr_only == 1 || c->udp_multi_pool_half_seq ||
                         c->udp_multi_pool_seq) && prior_dq);
    else if (n_obs == 0u)
        probe_is_seq = (c->nat[OP_FAM_V4].type == NAT_EASY_SYM_INC ||
                        c->nat[OP_FAM_V4].type == NAT_EASY_SYM_DEC ||
                        ((c->nat[OP_FAM_V4].udp_addr_only == 1 || c->udp_multi_pool_half_seq ||
                          c->udp_multi_pool_seq) && prior_dq));
    if (!probe_is_seq)
        return 0;
    if (!c->udp_dq_port[0] && !c->udp_dq_port[1] &&
        c->nat[OP_FAM_V4].second >= 1024u && c->nat[OP_FAM_V4].dep_port >= 1024u &&
        (!c->started_mono || (now >= c->started_mono && now - c->started_mono <= 30 * NS))) {
        if ((c->nat[OP_FAM_V4].second >= 33000u || c->nat[OP_FAM_V4].dep_port >= 33000u) &&
            c->udp_dq_half == 1)
            c->udp_dq_half = c->udp_multi_pool_seq ? 2 : 0;
        if (tcp_dq_min_dist(c->nat[OP_FAM_V4].second, c->nat[OP_FAM_V4].dep_port, c->udp_dq_half) <=
                SYM_WINDOW_MAX &&
            tcp_dq_min_dist(c->nat[OP_FAM_V4].dep_port, t->mapped_port, c->udp_dq_half) >=
                2 * SYM_WINDOW_HARD) {
            c->udp_dq_port[1] = c->nat[OP_FAM_V4].dep_port;
            c->udp_dq_at[1] = now;
        }
    }
    uint16_t tips[DQ_QUEUE_MAX] = {0};
    unsigned n_tips = 0;
    if (n_cl > 0u) {
        for (unsigned k = 0; k < n_cl && n_tips < DQ_QUEUE_MAX; ++k)
            tips[n_tips++] = cl_tip[k];
    } else {
        tips[n_tips++] = t->mapped_port;
    }
    unsigned eff_rate = c->udp_dq_rate ? c->udp_dq_rate : 16u;
    unsigned known_queues = 0;
    for (unsigned k = 0; k < DQ_QUEUE_MAX; ++k)
        if (c->udp_dq_port[k] && c->udp_dq_at[k] && now >= c->udp_dq_at[k] && now - c->udp_dq_at[k] <= 90 * NS)
            ++known_queues;
    if (n_tips > known_queues)
        known_queues = n_tips;
    if (!known_queues)
        known_queues = 1u;
    for (unsigned s = 0; s < n_tips; ++s) {
        uint16_t tip = tips[s];
        int match = -1;
        for (unsigned k = 0; k < DQ_QUEUE_MAX; ++k) {
            if (!c->udp_dq_port[k] || !c->udp_dq_at[k] || now < c->udp_dq_at[k] ||
                now - c->udp_dq_at[k] > 90 * NS)
                continue;
            double dt_s = (double)(now - c->udp_dq_at[k]) / (double)NS;
            int32_t drift = dir * (int32_t)((double)eff_rate * dt_s + 0.5);
            uint16_t proj = tcp_dq_project_port(c->udp_dq_port[k], drift, c->udp_dq_half);
            if (tcp_dq_min_dist(tip, proj, c->udp_dq_half) <= 3072u) {
                match = (int)k;
                if (dt_s >= 1.0) {
                    uint16_t fwd = (c->udp_dq_half && tip < 32768u && c->udp_dq_port[k] < 32768u)
                                       ? (uint16_t)(((uint32_t)tip + 31744u - c->udp_dq_port[k]) % 31744u)
                                   : (c->udp_dq_half == 2 && tip >= 32768u && c->udp_dq_port[k] >= 32768u)
                                       ? (uint16_t)(((uint32_t)tip + 32768u - c->udp_dq_port[k]) % 32768u)
                                       : (dir > 0 ? tcp_port_fwd_diff(tip, c->udp_dq_port[k])
                                                  : tcp_port_fwd_diff(c->udp_dq_port[k], tip));
                    if (fwd <= 8192u) {
                        unsigned self_q = c->nat[OP_FAM_V4].udp_addr_only == 1
                                              ? 0u
                                              : (self_pkts_prev / (known_queues > 2u && c->udp_dq_half == 2
                                                                       ? 2u
                                                                       : known_queues));
                        unsigned net = (c->udp_dq_half == 2 && self_q > 256u &&
                                        fwd < self_q && fwd >= 16u && fwd <= 4096u)
                                           ? (unsigned)fwd
                                           : (fwd > self_q ? (unsigned)fwd - self_q : 0u);
                        if (net > 0u) {
                            unsigned r = (unsigned)((double)net / dt_s + 0.5);
                            if (r > UDP_SYM_RATE_MAX)
                                r = UDP_SYM_RATE_MAX;
                            c->udp_dq_rate = c->udp_dq_rate ? (c->udp_dq_rate + r) / 2u : r;
                        }
                    }
                }
                break;
            }
        }
        if (match < 0) {
            unsigned oldest = 0;
            for (unsigned k = 0; k < DQ_QUEUE_MAX; ++k) {
                if (!c->udp_dq_port[k] || (now > c->udp_dq_at[k] && now - c->udp_dq_at[k] > 90 * NS)) {
                    match = (int)k;
                    break;
                }
                if (c->udp_dq_at[k] < c->udp_dq_at[oldest])
                    oldest = k;
            }
            if (match < 0)
                match = (int)oldest;
        }
        c->udp_dq_port[match] = tip;
        c->udp_dq_at[match] = now;
    }
    t->own_udp_seq_q_count = 0;
    t->own_udp_seq_q[t->own_udp_seq_q_count++] = t->mapped_port;
    for (unsigned s = 0; s < n_tips && t->own_udp_seq_q_count < DQ_QUEUE_MAX; ++s) {
        int dup = 0;
        for (unsigned j = 0; j < t->own_udp_seq_q_count; ++j)
            if (abs((int)tips[s] - (int)t->own_udp_seq_q[j]) < 2 * SYM_WINDOW_HARD) {
                dup = 1;
                break;
            }
        if (!dup)
            t->own_udp_seq_q[t->own_udp_seq_q_count++] = tips[s];
    }
    for (unsigned k = 0; k < DQ_QUEUE_MAX && t->own_udp_seq_q_count < DQ_QUEUE_MAX; ++k) {
        if (!c->udp_dq_port[k] || !c->udp_dq_at[k] || now < c->udp_dq_at[k] ||
            now - c->udp_dq_at[k] > 90 * NS)
            continue;
        double dt_s = (double)(now - c->udp_dq_at[k]) / (double)NS;
        uint16_t proj = tcp_dq_project_port(c->udp_dq_port[k],
                                            dir * (int32_t)((double)c->udp_dq_rate * dt_s + 0.5),
                                            c->udp_dq_half);
        int dup = 0;
        for (unsigned j = 0; j < t->own_udp_seq_q_count; ++j)
            if (abs((int)proj - (int)t->own_udp_seq_q[j]) < 2 * SYM_WINDOW_HARD) {
                dup = 1;
                break;
            }
        if (!dup)
            t->own_udp_seq_q[t->own_udp_seq_q_count++] = proj;
    }
    uint16_t seq_alt = t->own_udp_seq_q_count >= 2u ? t->own_udp_seq_q[1] : 0;
    if (dual_seq_out && (seq_alt != 0 || (c->nat[OP_FAM_V4].udp_addr_only == 1 && probe_is_seq)))
        *dual_seq_out = 1;
    return seq_alt;
}
/* Keep the product inside the spray budget by halving every interval around its centre.
 * A pool above the budget is narrowed, never published as it stands: the spray is a burst
 * on a shared link and the peer has no way to refuse it. */
static unsigned tcp_spray_budget_cap_max(unsigned max_cap) {
    unsigned cap = max_cap;
#if !defined(_WIN32)
    struct rlimit rl;
    if (getrlimit(RLIMIT_NOFILE, &rl) == 0 && rl.rlim_cur != RLIM_INFINITY) {
        if (rl.rlim_cur < 8192u && (rl.rlim_max == RLIM_INFINITY || rl.rlim_max > rl.rlim_cur)) {
            struct rlimit up = rl;
            up.rlim_cur = (rl.rlim_max == RLIM_INFINITY || rl.rlim_max >= 8192u) ? 8192u : rl.rlim_max;
            if (setrlimit(RLIMIT_NOFILE, &up) == 0)
                rl = up;
        }
        if (rl.rlim_cur <= TCP_SPRAY_FD_RESERVE + 64u) {
            cap = 64u;
        } else {
            unsigned avail = (unsigned)(rl.rlim_cur - TCP_SPRAY_FD_RESERVE);
            if (avail < cap)
                cap = avail;
        }
    }
#else
    if (cap > TCP_PINNED_SPRAY_MAX)
        cap = TCP_PINNED_SPRAY_MAX;
#endif
    return cap;
}
static inline unsigned tcp_spray_budget_cap(void) {
    return tcp_spray_budget_cap_max(TCP_SPRAY_HOLD_MAX);
}
static uint16_t tcp_port_wrap_add(uint16_t base, int32_t delta) {
    if (base >= 1024u) {
        const int32_t span = 64512;
        int32_t off = ((int32_t)base - 1024 + delta) % span;
        if (off < 0)
            off += span;
        return (uint16_t)(1024 + off);
    }
    int32_t port = (int32_t)base + delta;
    if (port < 1)
        port = 1;
    if (port > 65535)
        port = 65535;
    return (uint16_t)port;
}
static uint16_t udp_port_half_wrap_add(uint16_t base, int32_t delta) {
    if (base >= 1024u && base < 32768u) {
        const int32_t span = 31744; /* 32768 - 1024 */
        int32_t off = ((int32_t)base - 1024 + delta) % span;
        if (off < 0)
            off += span;
        return (uint16_t)(1024 + off);
    }
    return tcp_port_wrap_add(base, delta);
}
static uint16_t half_card_wrap_add(uint16_t base, int32_t delta) {
    if (base >= 1024u && base < 32768u)
        return udp_port_half_wrap_add(base, delta);
    if (base >= 32768u) {
        const int32_t span = 32768; /* 65536 - 32768 */
        int32_t off = ((int32_t)base - 32768 + delta) % span;
        if (off < 0)
            off += span;
        return (uint16_t)(32768 + off);
    }
    return tcp_port_wrap_add(base, delta);
}
static uint16_t tcp_port_fwd_diff(uint16_t newer, uint16_t older) {
    if (newer >= 1024u && older >= 1024u)
        return newer >= older ? (uint16_t)(newer - older)
                              : (uint16_t)(64512u - (unsigned)(older - newer));
    return newer >= older ? (uint16_t)(newer - older) : 0u;
}
static void tcp_blades_update_ex(tcp_blade *blades, unsigned *count, const op_addr *mapped,
                                 unsigned n, uint16_t local_port, uint64_t now) {
    if (!blades || !count || !mapped)
        return;
    for (unsigned i = 0; i < n; ++i) {
        uint16_t port = op_addr_port(&mapped[i]);
        if (!mapped[i].len || !port)
            continue;
        unsigned k;
        for (k = 0; k < *count; ++k)
            if (op_addr_equal(&blades[k].addr, &mapped[i]))
                break;
        if (k == *count) {
            if (*count >= TCP_POOL_ADDR_MAX)
                continue;
            memset(&blades[k], 0, sizeof(blades[k]));
            blades[k].addr = mapped[i];
            op_addr_set_port(&blades[k].addr, port);
            blades[k].port = port;
            blades[k].local_port = local_port;
            blades[k].rate = 0;
            blades[k].at = now;
            ++(*count);
            continue;
        }
        int cur_preserved = local_port >= 1024u && port == local_port;
        int prev_preserved = blades[k].local_port >= 1024u && blades[k].port == blades[k].local_port;
        int cross_socket = local_port >= 1024u && blades[k].local_port >= 1024u &&
                           local_port != blades[k].local_port;
        if (cur_preserved || prev_preserved) {
            blades[k].rate = 0;
        } else if (!cross_socket && now > blades[k].at) {
            uint64_t dt_ns = now - blades[k].at;
            if (dt_ns >= (uint64_t)TCP_BLADE_RATE_MIN_DT_MS * MS &&
                dt_ns <= (uint64_t)TCP_BLADE_RATE_MAX_DT_S * NS) {
                uint16_t diff = tcp_port_fwd_diff(port, blades[k].port);
                if (diff <= TCP_BLADE_SUBPOOL_JUMP) {
                    unsigned r = (unsigned)((double)diff * (double)NS / (double)dt_ns + 0.5);
                    if (r > TCP_BLADE_RATE_MAX)
                        r = TCP_BLADE_RATE_MAX;
                    if (r == 0)
                        blades[k].rate = 0;
                    else
                        blades[k].rate = blades[k].rate
                                             ? (uint16_t)((blades[k].rate + r) / 2u)
                                             : (uint16_t)r;
                } else {
                    /* Carrier CGNATs often host multiple port sub-pools / PBA blocks per
                     * public IP (e.g. 18678 -> 44914 -> 18858 across rounds). A jump > 8192
                     * ports is a sub-pool switch, not an 800+/s linear drift ramp. */
                    blades[k].rate = 0;
                }
            }
        } else if (cross_socket && now > blades[k].at) {
            /* Different local source sockets on a sequential CGNAT still advance the
             * external port counter monotonically, whereas OS ephemeral port jumps do not
             * reflect per-second drift unless within a narrow sequential delta (<= 512). */
            uint64_t dt_ns = now - blades[k].at;
            uint16_t diff = tcp_port_fwd_diff(port, blades[k].port);
            if (dt_ns >= (uint64_t)TCP_BLADE_RATE_MIN_DT_MS * MS &&
                dt_ns <= (uint64_t)TCP_BLADE_RATE_MAX_DT_S * NS && diff <= 512u) {
                unsigned r = (unsigned)((double)diff * (double)NS / (double)dt_ns + 0.5);
                if (r > TCP_BLADE_RATE_MAX)
                    r = TCP_BLADE_RATE_MAX;
                blades[k].rate = r == 0 ? 0
                                        : (blades[k].rate ? (uint16_t)((blades[k].rate + r) / 2u)
                                                          : (uint16_t)r);
            } else if (diff > TCP_BLADE_SUBPOOL_JUMP) {
                blades[k].rate = 0;
            }
        }
        op_addr_set_port(&blades[k].addr, port);
        blades[k].port = port;
        if (local_port)
            blades[k].local_port = local_port;
        blades[k].at = now;
    }
}
static void tcp_blades_update(tcp_blade *blades, unsigned *count, const op_addr *mapped,
                              unsigned n, uint64_t now) {
    tcp_blades_update_ex(blades, count, mapped, n, 0, now);
}
static unsigned tcp_blades_export(const tcp_blade *src, unsigned src_count, uint64_t now,
                                  tcp_blade *out, unsigned max) {
    unsigned n = 0;
    for (unsigned i = 0; i < src_count && n < max; ++i) {
        if (!src[i].addr.len || !src[i].port)
            continue;
        out[n] = src[i];
        if (now > src[i].at && src[i].rate > 0 && now - src[i].at <= 60 * NS) {
            int32_t drift = (int32_t)((double)src[i].rate * (double)(now - src[i].at) / (double)NS + 0.5);
            out[n].port = tcp_port_wrap_add(src[i].port, drift);
            op_addr_set_port(&out[n].addr, out[n].port);
        }
        out[n].at = now;
        ++n;
    }
    return n;
}
static uint16_t tcp_blade_comb_port_strided(const tcp_blade *blade, double elapsed_s,
                                            unsigned pass, unsigned slot_idx, uint32_t stride) {
    if (!stride)
        stride = TCP_BLADE_STRIDE;
    int32_t lead = blade->rate > 0 ? -512 : -128;
    int32_t drift = blade->rate > 0 ? (int32_t)((double)blade->rate * elapsed_s + 0.5) : 0;
    int32_t phase = (int32_t)((pass * 7u) % stride);
    return tcp_port_wrap_add(blade->port, drift + lead + phase + (int32_t)(slot_idx * stride));
}
static inline uint16_t tcp_blade_comb_port(const tcp_blade *blade, double elapsed_s, unsigned pass,
                                           unsigned slot_idx, unsigned slots_per_blade) {
    (void)slots_per_blade;
    return tcp_blade_comb_port_strided(blade, elapsed_s, pass, slot_idx, TCP_BLADE_STRIDE);
}
static uint16_t udp_blade_center_port(const tcp_blade *blade, double elapsed_s) {
    int32_t drift = blade->rate > 0 ? (int32_t)((double)blade->rate * elapsed_s + 0.5) : 0;
    return tcp_port_wrap_add(blade->port, drift);
}
static uint16_t udp_blade_comb_port_strided(const tcp_blade *blade, double elapsed_s,
                                            unsigned pass, unsigned slot_idx, uint32_t stride) {
    if (!stride)
        stride = UDP_BLADE_STRIDE;
    int32_t lead = blade->rate > 0 ? -1024 : -256;
    int32_t drift = blade->rate > 0 ? (int32_t)((double)blade->rate * elapsed_s + 0.5) : 0;
    int32_t phase = (int32_t)((pass * 7u) % stride);
    return tcp_port_wrap_add(blade->port, drift + lead + phase + (int32_t)(slot_idx * stride));
}
static inline uint16_t udp_blade_comb_port(const tcp_blade *blade, double elapsed_s, unsigned pass,
                                           unsigned slot_idx) {
    return udp_blade_comb_port_strided(blade, elapsed_s, pass, slot_idx, UDP_BLADE_STRIDE);
}
static void blade_affinity_note(fastp2p_client *c, uint64_t peer_id, const op_addr *from,
                                uint64_t now) {
    if (!c || !peer_id || !from || op_addr_family(from) != AF_INET || !from->u.in.sin_addr.s_addr)
        return;
    uint32_t ip4 = from->u.in.sin_addr.s_addr;
    uint16_t fport = op_addr_port(from);
    uint8_t half = fport >= 32768u ? 2u : (fport >= 1024u ? 1u : 0u);
    unsigned target = 0;
    uint64_t oldest = UINT64_MAX;
    for (unsigned i = 0; i < BLADE_AFFINITY_SLOTS; ++i) {
        if (c->blade_affinity[i].peer_id == peer_id) {
            c->blade_affinity[i].ipv4 = ip4;
            if (half)
                c->blade_affinity[i].port_half = half;
            c->blade_affinity[i].seen_at = now;
            return;
        }
        if (!c->blade_affinity[i].peer_id) {
            target = i;
            oldest = 0;
            break;
        }
        if (c->blade_affinity[i].seen_at < oldest) {
            oldest = c->blade_affinity[i].seen_at;
            target = i;
        }
    }
    c->blade_affinity[target].peer_id = peer_id;
    c->blade_affinity[target].ipv4 = ip4;
    c->blade_affinity[target].port_half = half;
    c->blade_affinity[target].seen_at = now;
}
static int blade_affinity_port_half(const fastp2p_client *c, uint64_t peer_id,
                                    const op_addr *peer_addr, uint64_t now) {
    if (!c || !peer_id || !peer_addr || op_addr_family(peer_addr) != AF_INET)
        return 0;
    uint32_t ip4 = peer_addr->u.in.sin_addr.s_addr;
    for (unsigned i = 0; i < BLADE_AFFINITY_SLOTS; ++i) {
        if (c->blade_affinity[i].peer_id == peer_id &&
            (!ip4 || c->blade_affinity[i].ipv4 == ip4) &&
            c->blade_affinity[i].port_half != 0u &&
            c->blade_affinity[i].seen_at && now >= c->blade_affinity[i].seen_at &&
            now - c->blade_affinity[i].seen_at <= BLADE_AFFINITY_TTL)
            return (int)c->blade_affinity[i].port_half;
    }
    return 0;
}
static int blade_affinity_index(const fastp2p_client *c, uint64_t peer_id, const tcp_blade *blades,
                                unsigned count, uint64_t now) {
    if (!c || !peer_id || !blades || count < 2)
        return -1;
    uint32_t ip4 = 0;
    for (unsigned i = 0; i < BLADE_AFFINITY_SLOTS; ++i) {
        if (c->blade_affinity[i].peer_id == peer_id && c->blade_affinity[i].ipv4 &&
            c->blade_affinity[i].seen_at && now >= c->blade_affinity[i].seen_at &&
            now - c->blade_affinity[i].seen_at <= BLADE_AFFINITY_TTL) {
            ip4 = c->blade_affinity[i].ipv4;
            break;
        }
    }
    if (!ip4)
        return -1;
    for (unsigned b = 0; b < count; ++b) {
        if (op_addr_family(&blades[b].addr) == AF_INET &&
            blades[b].addr.u.in.sin_addr.s_addr == ip4)
            return (int)b;
    }
    return -1;
}
static unsigned udp_own_rate_update(uint16_t prev_port, uint64_t prev_at, unsigned self_pkts,
                                    int up, uint16_t cur_port, uint64_t now, unsigned cur_rate) {
    if (!prev_port || !prev_at || !cur_port || now <= prev_at)
        return cur_rate;
    uint64_t dt_ns = now - prev_at;
    if (dt_ns < 1 * NS || dt_ns > 60 * NS)
        return cur_rate;
    uint16_t diff = up ? tcp_port_fwd_diff(cur_port, prev_port)
                       : tcp_port_fwd_diff(prev_port, cur_port);
    if (diff > 32256u)
        return cur_rate;
    unsigned net = diff > self_pkts ? (unsigned)diff - self_pkts : 0u;
    unsigned r = (unsigned)((double)net * (double)NS / (double)dt_ns + 0.5);
    if (r > UDP_SYM_RATE_MAX)
        r = UDP_SYM_RATE_MAX;
    if (r == 0)
        return cur_rate / 2u;
    return cur_rate ? (cur_rate + r) / 2u : r;
}
/* Detect a cross-round jump or queue switch larger than half the port space,
 * while ignoring a normal [32767 -> 1024] or [1024 -> 32767] half-range wrap. */
static int udp_own_port_jumped(uint16_t prev_port, uint64_t prev_at,
                               int up, uint16_t cur_port, uint64_t now) {
    if (!prev_port || !prev_at || !cur_port || now <= prev_at)
        return 0;
    uint64_t dt_ns = now - prev_at;
    if (dt_ns < 1 * NS || dt_ns > 60 * NS)
        return 0;
    uint16_t diff = up ? tcp_port_fwd_diff(cur_port, prev_port)
                       : tcp_port_fwd_diff(prev_port, cur_port);
    if (diff <= 32256u)
        return 0;
    if (up && prev_port >= 31744u && prev_port < 32768u && cur_port >= 1024u && cur_port < 2048u)
        return 0;
    if (!up && prev_port >= 1024u && prev_port < 2048u && cur_port >= 31744u && cur_port < 32768u)
        return 0;
    return 1;
}
static int udp_easy_should_escalate(const fastp2p_client *c) {
    return c->udp_dest_hashed || c->udp_bg_rate >= UDP_EASY_SYM_ESCALATE_RATE ||
           c->udp_easy_escalated || c->udp_easy_fail_streak > 0;
}
static void tcp_pool_narrow(unsigned addr_count, uint16_t *lo, uint16_t *hi, unsigned spans) {    if (!addr_count || !spans)
        return;
    for (;;) {
        unsigned total = 0;
        for (unsigned s = 0; s < spans; ++s)
            total += (unsigned)(hi[s] - lo[s] + 1);
        if (total * addr_count <= TCP_POOL_TARGET_MAX)
            return;
        int shrunk = 0;
        for (unsigned s = 0; s < spans; ++s) {
            unsigned width = (unsigned)(hi[s] - lo[s] + 1);
            if (width <= 1)
                continue;
            unsigned centre = ((unsigned)lo[s] + hi[s]) / 2;
            unsigned half = width / 4; /* the new width is half of the old one */
            lo[s] = (uint16_t)(centre > half ? centre - half : 1);
            hi[s] = (uint16_t)(centre + half > 65535 ? 65535 : centre + half);
            if ((unsigned)(hi[s] - lo[s] + 1) < width)
                shrunk = 1;
        }
        if (!shrunk)
            return;
    }
}
static void sort_doubles(double *a, unsigned n) {
    for (unsigned i = 1; i < n; ++i) {
        double key = a[i];
        unsigned j = i;
        while (j > 0 && a[j - 1] > key) {
            a[j] = a[j - 1];
            --j;
        }
        a[j] = key;
    }
}
static unsigned tcp_alloc_bg_rate(const fp_tcp_family *sample, int step, uint64_t now) {
    if (!sample || !step || sample->samples < 3)
        return 0;
    unsigned n = sample->samples < FP_TCP_PROBE_MAX ? sample->samples : FP_TCP_PROBE_MAX;
    uint64_t t_first = sample->sample_at[0] ? sample->sample_at[0] : sample->started_at;
    uint64_t t_last = sample->sample_at[n - 1]
                          ? sample->sample_at[n - 1]
                          : (sample->last_sample_at ? sample->last_sample_at : now);
    if (!t_first || t_last <= t_first || t_last - t_first < 100 * MS)
        return 0;
    uint64_t ts[FP_TCP_PROBE_MAX];
    int have_per_slot = (sample->sample_at[0] > 0 && sample->sample_at[n - 1] > sample->sample_at[0]);
    for (unsigned i = 0; i < n; ++i) {
        if (have_per_slot && sample->sample_at[i] >= t_first)
            ts[i] = sample->sample_at[i];
        else
            ts[i] = t_first + (t_last - t_first) * (uint64_t)i / (uint64_t)(n - 1u);
    }
    int dir = step > 0 ? 1 : -1;
    unsigned step_mag = (unsigned)(step < 0 ? -step : step);
    double slopes[FP_TCP_PROBE_MAX * FP_TCP_PROBE_MAX];
    unsigned m = 0;
    for (unsigned i = 0; i < n; ++i) {
        uint16_t pi = op_addr_port(&sample->mapped[i]);
        if (!pi)
            continue;
        for (unsigned j = i + 1u; j < n; ++j) {
            uint16_t pj = op_addr_port(&sample->mapped[j]);
            if (!pj || ts[j] <= ts[i] || ts[j] - ts[i] < 50 * MS)
                continue;
            uint16_t mod_diff = dir > 0 ? tcp_port_fwd_diff(pj, pi) : tcp_port_fwd_diff(pi, pj);
            if (mod_diff == 0 || mod_diff > 16384u)
                continue;
            unsigned self_span = (j - i) * step_mag;
            double net = mod_diff > self_span ? (double)(mod_diff - self_span) : 0.0;
            slopes[m++] = net * (double)NS / (double)(ts[j] - ts[i]);
        }
    }
    if (!m)
        return 0;
    sort_doubles(slopes, m);
    double med = slopes[(m - 1u) / 2u];
    if (med <= 0.0)
        return 0;
    unsigned rate = (unsigned)(med + 0.5);
    return rate > TCP_DRIFT_RATE_MAX ? TCP_DRIFT_RATE_MAX : rate;
}
static unsigned tcp_peer_drift_shift(const tunnel *t, uint64_t now) {
    if (!t || !t->peer_tcp_rate || !t->peer_tcp_learned_at || now <= t->peer_tcp_learned_at)
        return 0;
    double age_s = (double)(now - t->peer_tcp_learned_at) / (double)NS;
    if (age_s > 3.0)
        age_s = 3.0;
    double var_s = (double)t->rtt_var_ms / 1000.0;
    unsigned shift = (unsigned)((double)t->peer_tcp_rate * (age_s + var_s * 0.5) + 0.5);
    return shift > TCP_DRIFT_SHIFT_MAX ? TCP_DRIFT_SHIFT_MAX : shift;
}
static void append_sample_port(uint16_t *ports, size_t *count, size_t cap, uint16_t port) {
    if (!port || *count >= cap)
        return;
    for (size_t i = 0; i < *count; ++i)
        if (ports[i] == port)
            return;
    ports[(*count)++] = port;
}
static int pba_anchor_bounds(const fp_tcp_port_model *model, uint16_t anchor,
                             uint16_t *lo_out, uint16_t *hi_out) {
    if (!model || model->kind != FP_TCP_MAP_PBA_BLOCK || model->block_hi <= model->block_lo)
        return 0;
    unsigned span = (unsigned)(model->block_hi - model->block_lo + 1u);
    if (span < 64u || span > NAT_PBA_MAX_SPAN)
        return 0;
    if (!anchor || (anchor >= model->block_lo && anchor <= model->block_hi)) {
        *lo_out = model->block_lo;
        *hi_out = model->block_hi;
        return 1;
    }
    if (anchor >= 1024u && model->block_size >= 64u && model->block_size <= NAT_PBA_MAX_SPAN &&
        (model->block_size & (model->block_size - 1u)) == 0u) {
        int bin_aligned = ((uint32_t)model->block_lo & ((uint32_t)model->block_size - 1u)) == 0u;
        int dec_aligned = (model->block_lo % 1000u) == 0u && model->block_size <= 512u;
        if (!bin_aligned && !dec_aligned && model->block_size <= 512u) {
            uint32_t bsz = model->block_size;
            if (anchor < model->block_lo && (uint32_t)model->block_lo - (uint32_t)anchor <= bsz / 2u) {
                uint32_t lo = anchor;
                uint32_t hi = lo + bsz - 1u;
                if (hi <= 65535u) {
                    *lo_out = (uint16_t)lo;
                    *hi_out = (uint16_t)hi;
                    return 1;
                }
            } else if (anchor > model->block_hi && (uint32_t)anchor - (uint32_t)model->block_hi <= bsz / 2u) {
                uint32_t hi = anchor;
                uint32_t lo = hi + 1u - bsz;
                if (lo >= 1024u) {
                    *lo_out = (uint16_t)lo;
                    *hi_out = (uint16_t)hi;
                    return 1;
                }
            }
        }
        if (dec_aligned) {
            uint32_t base_1000 = ((uint32_t)anchor / 1000u) * 1000u;
            if (base_1000 >= 1024u) {
                uint32_t dlo = base_1000 +
                               (((uint32_t)anchor - base_1000) / (uint32_t)model->block_size) *
                                   (uint32_t)model->block_size;
                uint32_t dhi = dlo + (uint32_t)model->block_size - 1u;
                if (dlo >= 1024u && dhi <= 65535u) {
                    *lo_out = (uint16_t)dlo;
                    *hi_out = (uint16_t)dhi;
                    return 1;
                }
            }
        }
        uint32_t lo = (uint32_t)anchor & ~((uint32_t)model->block_size - 1u);
        uint32_t hi = lo + (uint32_t)model->block_size - 1u;
        if (lo >= 1024u && hi <= 65535u) {
            *lo_out = (uint16_t)lo;
            *hi_out = (uint16_t)hi;
            return 1;
        }
    }
    return 0;
}
static void tcp_pba_env_note(fastp2p_client *c, const char *ip, uint16_t port) {
    if (!c || !ip || !ip[0] || port < 1024u)
        return;
    if (strcmp(c->tcp_pba_env_ip, ip) != 0) {
        snprintf(c->tcp_pba_env_ip, sizeof(c->tcp_pba_env_ip), "%s", ip);
        c->tcp_pba_env_min = port;
        c->tcp_pba_env_max = port;
        c->tcp_pba_env_samples = 1u;
        c->tcp_pba_env_wide = 0;
        memset(c->tcp_pba_env_ring, 0, sizeof(c->tcp_pba_env_ring));
        c->tcp_pba_env_ring[0] = port;
        c->tcp_pba_env_ring_count = 1u;
        c->tcp_pba_env_ring_pos = 1u;
        return;
    }
    if (!c->tcp_pba_env_ring_count ||
        c->tcp_pba_env_ring[(c->tcp_pba_env_ring_pos + 31u) % 32u] != port) {
        c->tcp_pba_env_ring[c->tcp_pba_env_ring_pos % 32u] = port;
        c->tcp_pba_env_ring_pos = (c->tcp_pba_env_ring_pos + 1u) % 32u;
        if (c->tcp_pba_env_ring_count < 32u)
            ++c->tcp_pba_env_ring_count;
    }
    if (!c->tcp_pba_env_samples) {
        c->tcp_pba_env_min = port;
        c->tcp_pba_env_max = port;
    } else if (!c->tcp_pba_env_wide) {
        if (port < c->tcp_pba_env_min)
            c->tcp_pba_env_min = port;
        if (port > c->tcp_pba_env_max)
            c->tcp_pba_env_max = port;
    }
    ++c->tcp_pba_env_samples;
    if ((uint32_t)c->tcp_pba_env_max - (uint32_t)c->tcp_pba_env_min >= NAT_PBA_MAX_SPAN) {
        c->tcp_pba_env_wide = 1;
        /* Recover single-block detection if the latest sliding window settled into one block. */
        if (c->tcp_pba_env_ring_count >= 12u) {
            uint16_t rmin = UINT16_MAX, rmax = 0;
            for (unsigned i = 0; i < 12u; ++i) {
                uint16_t rp = c->tcp_pba_env_ring[(c->tcp_pba_env_ring_pos + 32u - 1u - i) % 32u];
                if (rp < rmin) rmin = rp;
                if (rp > rmax) rmax = rp;
            }
            if (rmax >= rmin && (uint32_t)rmax - (uint32_t)rmin < NAT_PBA_MAX_SPAN) {
                c->tcp_pba_env_min = rmin;
                c->tcp_pba_env_max = rmax;
                c->tcp_pba_env_wide = 0;
            }
        }
    }
}
static size_t collect_own_tcp_ports(const fastp2p_client *c, const tunnel *t,
                                    const char *mapped_ip, uint16_t out[64]) {
    size_t n = 0;
    if (c && mapped_ip && mapped_ip[0] && !strcmp(c->tcp_pba_env_ip, mapped_ip)) {
        for (unsigned i = 0; i < c->tcp_pba_env_ring_count && i < 32u; ++i) {
            uint16_t p = c->tcp_pba_env_ring[i];
            if (p >= 1024u)
                append_sample_port(out, &n, 64, p);
        }
    }
    op_addr own_v4 = {0};
    if (c && mapped_ip && mapped_ip[0] && !op_addr_from_text(&own_v4, mapped_ip, 0)) {
        const fp_tcp_family *cat = &c->tcp_nat.family[OP_FAM_V4];
        for (unsigned i = 0; i < cat->samples && i < FP_TCP_PROBE_MAX; ++i) {
            if (cat->mapped[i].len && same_host(&cat->mapped[i], &own_v4))
                append_sample_port(out, &n, 64, op_addr_port(&cat->mapped[i]));
        }
    }
    if (t) {
        if (t->mapped_port >= 1024u)
            append_sample_port(out, &n, 64, t->mapped_port);
        if (t->tcp_last_port >= 1024u)
            append_sample_port(out, &n, 64, t->tcp_last_port);
    }
    return n;
}
static unsigned detect_multi_pba_blocks_from_ports(const uint16_t *ports, size_t n,
                                                   unsigned min_small_n, unsigned min_large_n,
                                                   uint16_t lo_out[4], uint16_t hi_out[4]) {
    if (!ports || n < min_small_n)
        return 0;
    static const uint16_t sizes[] = {64u, 128u, 256u, 512u, 1024u};
    for (unsigned si = 0; si < sizeof(sizes) / sizeof(sizes[0]); ++si) {
        uint16_t bsz = sizes[si];
        if (bsz > 256u && n < min_large_n)
            break;
        uint16_t blo[4] = {0}, bhi[4] = {0};
        unsigned bcnt = 0;
        int all_fit = 1;
        for (size_t i = 0; i < n; ++i) {
            uint32_t lo = (uint32_t)ports[i] & ~((uint32_t)bsz - 1u);
            uint32_t hi = lo + (uint32_t)bsz - 1u;
            if (lo < 1024u || hi > 65535u) {
                all_fit = 0;
                break;
            }
            int seen = 0;
            for (unsigned k = 0; k < bcnt; ++k)
                if (blo[k] == (uint16_t)lo) {
                    seen = 1;
                    break;
                }
            if (!seen) {
                if (bcnt >= 4u) {
                    all_fit = 0;
                    break;
                }
                blo[bcnt] = (uint16_t)lo;
                bhi[bcnt] = (uint16_t)hi;
                ++bcnt;
            }
        }
        if (all_fit && bcnt >= 2u && bcnt <= 4u) {
            /* Sort blocks ascending for deterministic coprime indexing and sibling check. */
            for (unsigned i = 1; i < bcnt; ++i) {
                uint16_t vlo = blo[i], vhi = bhi[i];
                unsigned j = i;
                while (j > 0 && blo[j - 1] > vlo) {
                    blo[j] = blo[j - 1];
                    bhi[j] = bhi[j - 1];
                    --j;
                }
                blo[j] = vlo;
                bhi[j] = vhi;
            }
            /* If two sub-blocks belong to the same aligned 2*bsz parent block and still form
             * >= 2 blocks at 2*bsz, prefer the larger block size so we never under-estimate. */
            if (bsz < 1024u && (bsz < 256u || n >= min_large_n)) {
                int has_sibling_pair = 0;
                unsigned parent_cnt = 1u;
                uint32_t parent_mask = ~((uint32_t)(bsz * 2u) - 1u);
                for (unsigned i = 1; i < bcnt; ++i) {
                    if (((uint32_t)blo[i - 1] & parent_mask) == ((uint32_t)blo[i] & parent_mask))
                        has_sibling_pair = 1;
                    else
                        ++parent_cnt;
                }
                if (has_sibling_pair && parent_cnt >= 2u)
                    continue;
            }
            for (unsigned i = 0; i < bcnt; ++i) {
                lo_out[i] = blo[i];
                hi_out[i] = bhi[i];
            }
            return bcnt;
        }
    }
    return 0;
}
static unsigned detect_tcp_multi_pba_blocks(const fastp2p_client *c, const tunnel *t,
                                            uint16_t lo_out[4], uint16_t hi_out[4]) {
    if (!c || !t || !t->mapped_ip[0])
        return 0;
    uint16_t ports[64];
    size_t n = collect_own_tcp_ports(c, t, t->mapped_ip, ports);
    return detect_multi_pba_blocks_from_ports(ports, n, 12u, 14u, lo_out, hi_out);
}
static int detect_ip_mod_step(const fastp2p_client *c, const tunnel *t,
                              const char *mapped_ip, unsigned min_n_override,
                              uint8_t *step_out, uint8_t *rem_out) {
    if (!c || !mapped_ip || !mapped_ip[0])
        return 0;
    op_addr own_v4 = {0};
    if (op_addr_from_text(&own_v4, mapped_ip, 0))
        return 0;
    uint16_t ports[96];
    size_t n = 0;
    unsigned sock_groups = 0;
    if (!strcmp(c->tcp_pba_env_ip, mapped_ip) && c->tcp_pba_env_ring_count > 0u) {
        size_t before = n;
        for (unsigned i = 0; i < c->tcp_pba_env_ring_count && i < 32u; ++i) {
            uint16_t p = c->tcp_pba_env_ring[i];
            if (p >= 1024u)
                append_sample_port(ports, &n, 96, p);
        }
        size_t added = n - before;
        if (added >= 8u)
            sock_groups += 3u;
        else if (added >= 2u)
            sock_groups += 2u;
        else if (added == 1u)
            sock_groups += 1u;
    }
    {
        const fp_tcp_family *cat = &c->tcp_nat.family[OP_FAM_V4];
        size_t before = n;
        for (unsigned i = 0; i < cat->samples && i < FP_TCP_PROBE_MAX; ++i) {
            if (cat->mapped[i].len && same_host(&cat->mapped[i], &own_v4))
                append_sample_port(ports, &n, 96, op_addr_port(&cat->mapped[i]));
        }
        if (n > before)
            ++sock_groups;
    }
    {
        size_t before = n;
        for (unsigned i = 0; i < c->udp_pool_witness_count && i < FP_TCP_PROBE_MAX; ++i) {
            if (c->udp_pool_witness_mapped[i].len && same_host(&c->udp_pool_witness_mapped[i], &own_v4))
                append_sample_port(ports, &n, 96, op_addr_port(&c->udp_pool_witness_mapped[i]));
        }
        if (n > before)
            ++sock_groups;
    }
    if ((c->nat[OP_FAM_V4].observed.len && same_host(&c->nat[OP_FAM_V4].observed, &own_v4)) ||
        (c->ip[OP_FAM_V4][0] && !strcmp(c->ip[OP_FAM_V4], mapped_ip))) {
        size_t before = n;
        append_sample_port(ports, &n, 96, c->nat[OP_FAM_V4].port);
        append_sample_port(ports, &n, 96, c->nat[OP_FAM_V4].second);
        append_sample_port(ports, &n, 96, c->nat[OP_FAM_V4].dep_port);
        if (n > before)
            ++sock_groups;
        if (c->nat[OP_FAM_V4].port2 >= 1024u && c->nat[OP_FAM_V4].port2 != c->nat[OP_FAM_V4].port) {
            append_sample_port(ports, &n, 96, c->nat[OP_FAM_V4].port2);
            ++sock_groups;
        }
    }
    if (t && (!t->mapped_ip[0] || !strcmp(t->mapped_ip, mapped_ip))) {
        size_t before = n;
        append_sample_port(ports, &n, 96, t->mapped_port);
        if (t->transport == FASTP2P_TRANSPORT_TCP) {
            append_sample_port(ports, &n, 96, t->tcp_last_port);
        } else if (t->transport == FASTP2P_TRANSPORT_QUIC) {
            for (int i = 0; i < UDP_MAPPING_SAMPLES; ++i)
                append_sample_port(ports, &n, 96, t->probes[OP_FAM_V4].udp_ports[i]);
            for (int k = 0; k < UDP_AUX_PROBES; ++k)
                append_sample_port(ports, &n, 96, t->probes[OP_FAM_V4].udp_aux_ports[k]);
        }
        if (n > before)
            ++sock_groups;
    }
    unsigned min_n = min_n_override ? min_n_override : 9u;
    if (n < min_n)
        return 0;
    uint32_t g = 0;
    for (size_t i = 1; i < n; ++i) {
        uint32_t diff = ports[i] > ports[0] ? (uint32_t)(ports[i] - ports[0])
                                            : (uint32_t)(ports[0] - ports[i]);
        if (!diff)
            continue;
        uint32_t a = g, b = diff;
        if (!a) {
            g = b;
        } else {
            while (b) {
                uint32_t r = a % b;
                a = b;
                b = r;
            }
            g = a;
        }
    }
    uint32_t g_cap = sock_groups >= 4u ? 64u : (sock_groups >= 3u ? 16u : 8u);
    if (g > g_cap) {
        /* Cap to largest divisor <= g_cap so per-socket NPU sub-sharding (e.g. mod 32 = 4 * mod 8)
         * projects safely onto the exact IP-wide residue invariant when < 4 sockets contributed. */
        uint32_t reduced = 0;
        for (uint32_t cand = g_cap; cand >= 2u; --cand)
            if (g % cand == 0u) {
                reduced = cand;
                break;
            }
        g = reduced;
    }
    if (g < 2u || g > g_cap)
        return 0;
    if ((g == 2u && n < 16u) || (g == 3u && n < 12u) || (g < 8u && n < 10u))
        return 0;
    *step_out = (uint8_t)g;
    *rem_out = (uint8_t)(ports[0] % g);
    return 1;
}
static int detect_tcp_mod_step(const fastp2p_client *c, const tunnel *t,
                               uint8_t *step_out, uint8_t *rem_out) {
    if (!c || !t || !t->mapped_ip[0])
        return 0;
    return detect_ip_mod_step(c, t, t->mapped_ip, 9u, step_out, rem_out);
}
static int tcp_pba_env_bounds(const fastp2p_client *c, const char *mapped_ip,
                              uint16_t anchor, uint16_t *lo_out, uint16_t *hi_out) {
    if (!c || !mapped_ip || !mapped_ip[0])
        return 0;
    uint16_t emin = 0, emax = 0;
    unsigned total = 0;
    if (!c->tcp_pba_env_wide && c->tcp_pba_env_samples > 0 &&
        !strcmp(c->tcp_pba_env_ip, mapped_ip)) {
        emin = c->tcp_pba_env_min;
        emax = c->tcp_pba_env_max;
        total = c->tcp_pba_env_samples;
    }
    op_addr own_v4 = {0};
    if (!op_addr_from_text(&own_v4, mapped_ip, 0)) {
        const fp_tcp_family *cat = &c->tcp_nat.family[OP_FAM_V4];
        uint16_t cmin = 0, cmax = 0;
        unsigned cn = 0;
        int single_cat_ip = 1;
        for (unsigned i = 0; i < cat->samples && i < FP_TCP_PROBE_MAX; ++i) {
            if (!cat->mapped[i].len)
                continue;
            if (!same_host(&cat->mapped[i], &own_v4)) {
                single_cat_ip = 0;
                break;
            }
            uint16_t p = op_addr_port(&cat->mapped[i]);
            if (p < 1024u)
                continue;
            if (!cn)
                cmin = cmax = p;
            else {
                if (p < cmin) cmin = p;
                if (p > cmax) cmax = p;
            }
            ++cn;
        }
        if (single_cat_ip && cn >= 4u) {
            if (!total) {
                emin = cmin;
                emax = cmax;
                total = cn;
            } else {
                if (cmin < emin) emin = cmin;
                if (cmax > emax) emax = cmax;
                if (total < cn) total = cn;
            }
        }
        if (total >= 4u && c->udp_pool_witness_count >= 6u) {
            uint16_t umin = 0, umax = 0;
            unsigned un = 0;
            int single_udp_ip = 1;
            for (unsigned i = 0; i < c->udp_pool_witness_count && i < FP_TCP_PROBE_MAX; ++i) {
                if (!c->udp_pool_witness_mapped[i].len)
                    continue;
                if (!same_host(&c->udp_pool_witness_mapped[i], &own_v4)) {
                    single_udp_ip = 0;
                    break;
                }
                uint16_t p = op_addr_port(&c->udp_pool_witness_mapped[i]);
                if (p < 1024u)
                    continue;
                if (!un)
                    umin = umax = p;
                else {
                    if (p < umin) umin = p;
                    if (p > umax) umax = p;
                }
                ++un;
            }
            if (single_udp_ip && un >= 6u &&
                (uint32_t)umin + 32u >= (uint32_t)emin &&
                (uint32_t)umax <= (uint32_t)emax + 32u) {
                if (umin < emin) emin = umin;
                if (umax > emax) emax = umax;
                total += un;
            }
        }
    }
    if (anchor >= 1024u && total > 0u) {
        if (anchor < emin) emin = anchor;
        if (anchor > emax) emax = anchor;
    }
    if (total < 8u || emin < 1024u || emax < emin)
        return 0;
    uint32_t span = (uint32_t)emax - (uint32_t)emin;
    if (span >= NAT_PBA_MAX_SPAN)
        return 0;
    if (span >= 512u) {
        if (total < 10u)
            return 0;
        uint32_t wb = span < 1024u ? 1024u : (span < 2048u ? 2048u : 4096u);
        uint32_t wlo = (uint32_t)emin & ~(wb - 1u);
        uint32_t whi = wlo + wb - 1u;
        if (wlo < 1024u || whi > 65535u || emax > whi)
            return 0;
        *lo_out = (uint16_t)wlo;
        *hi_out = (uint16_t)whi;
        return 1;
    }
    uint32_t B = (span < 56u && total >= 16u) ? 64u
               : (span < 128u)                ? 128u
               : (span < 256u)                ? 256u
                                              : 512u;
    uint32_t blo = (uint32_t)emin & ~(B - 1u);
    uint32_t bhi = blo + B - 1u;
    int bfit = (blo >= 1024u && bhi <= 65535u && emax <= bhi);
    uint32_t base_1000 = ((uint32_t)emin / 1000u) * 1000u;
    uint32_t dlo = 0, dhi = 0;
    int dfit = 0;
    if (base_1000 >= 1024u) {
        dlo = base_1000 + (((uint32_t)emin - base_1000) / B) * B;
        dhi = dlo + B - 1u;
        dfit = (dlo >= 1024u && dhi <= 65535u && emax <= dhi);
    }
    uint32_t lo, hi;
    if (dfit && (!bfit || (dlo == base_1000 && blo < base_1000 && (uint32_t)emin - dlo <= 16u))) {
        lo = dlo;
        hi = dhi;
    } else if (bfit) {
        lo = blo;
        hi = bhi;
    } else {
        uint32_t pad = (B - 1u - span) / 2u;
        lo = (uint32_t)emin > 1024u + pad ? (uint32_t)emin - pad : 1024u;
        if (lo + B - 1u > 65535u)
            lo = 65536u - B;
        hi = lo + B - 1u;
    }
    *lo_out = (uint16_t)lo;
    *hi_out = (uint16_t)hi;
    return 1;
}
static void compute_pba_tips(const uint16_t *ports, size_t n, uint16_t pba_lo, uint16_t pba_hi,
                             uint16_t *tip1_out, uint16_t *tip2_out) {
    *tip1_out = 0;
    *tip2_out = 0;
    if (!ports || !n || pba_hi <= pba_lo)
        return;
    uint32_t span = (uint32_t)pba_hi - (uint32_t)pba_lo + 1u;
    uint16_t mid = (uint16_t)((uint32_t)pba_lo + span / 2u);
    uint16_t max_lo = 0, max_hi = 0;
    for (size_t i = 0; i < n; ++i) {
        uint16_t p = ports[i];
        if (p < pba_lo || p > pba_hi)
            continue;
        if (p < mid) {
            if (p > max_lo) max_lo = p;
        } else {
            if (p > max_hi) max_hi = p;
        }
    }
    if (max_lo && max_hi) {
        *tip1_out = max_lo;
        *tip2_out = max_hi;
    } else if (max_lo) {
        *tip1_out = max_lo;
    } else if (max_hi) {
        *tip1_out = max_hi;
    }
}
static int detect_catalog_pba_block(const fastp2p_client *c, const char *mapped_ip,
                                    uint16_t anchor, uint16_t *lo_out, uint16_t *hi_out) {
    if (tcp_pba_env_bounds(c, mapped_ip, anchor, lo_out, hi_out))
        return 1;
    const fp_tcp_family *cat = &c->tcp_nat.family[OP_FAM_V4];
    if (cat->samples < 4)
        return 0;
    uint16_t tports[FP_TCP_PROBE_MAX];
    size_t tn = 0;
    op_addr own_v4 = {0};
    int have_own = mapped_ip && mapped_ip[0] && !op_addr_from_text(&own_v4, mapped_ip, 0);
    op_addr first_ip = {0};
    for (unsigned i = 0; i < cat->samples && i < FP_TCP_PROBE_MAX; ++i) {
        if (!cat->mapped[i].len)
            continue;
        if (!first_ip.len)
            first_ip = cat->mapped[i];
        else if (!same_host(&cat->mapped[i], &first_ip))
            return 0;
        if (have_own && !same_host(&cat->mapped[i], &own_v4))
            return 0;
        append_sample_port(tports, &tn, FP_TCP_PROBE_MAX, op_addr_port(&cat->mapped[i]));
    }
    fp_tcp_port_model model;
    if (tn >= 4 && fp_tcp_classify_ports(tports, tn, 0, &model) == 0 &&
        pba_anchor_bounds(&model, anchor, lo_out, hi_out))
        return 1;
    return 0;
}
static int detect_tcp_pba_block(const fastp2p_client *c, const tunnel *t,
                                uint16_t *lo_out, uint16_t *hi_out) {
    uint16_t anchor = t->tcp_last_port ? t->tcp_last_port : t->mapped_port;
    if (t->tcp_own_pba_hi > t->tcp_own_pba_lo) {
        fp_tcp_port_model saved = {0};
        saved.kind = FP_TCP_MAP_PBA_BLOCK;
        saved.block_lo = t->tcp_own_pba_lo;
        saved.block_hi = t->tcp_own_pba_hi;
        saved.block_size = (uint16_t)(t->tcp_own_pba_hi - t->tcp_own_pba_lo + 1u);
        if (pba_anchor_bounds(&saved, anchor, lo_out, hi_out))
            return 1;
    }
    if (c && tcp_pba_env_bounds(c, t->mapped_ip, anchor, lo_out, hi_out))
        return 1;
    if (c && c->tcp_cached_pba_hi > c->tcp_cached_pba_lo &&
        (!t->mapped_ip[0] || !c->tcp_cached_pba_ip[0] || !strcmp(t->mapped_ip, c->tcp_cached_pba_ip))) {
        fp_tcp_port_model cached = {0};
        cached.kind = FP_TCP_MAP_PBA_BLOCK;
        cached.block_lo = c->tcp_cached_pba_lo;
        cached.block_hi = c->tcp_cached_pba_hi;
        cached.block_size = (uint16_t)(c->tcp_cached_pba_hi - c->tcp_cached_pba_lo + 1u);
        if (pba_anchor_bounds(&cached, anchor, lo_out, hi_out))
            return 1;
    }
    return c ? detect_catalog_pba_block(c, t->mapped_ip, anchor, lo_out, hi_out) : 0;
}
static void publish_tcp_pba_if_applicable(const fastp2p_client *c, tunnel *t, json_object *j) {
    if (t->transport != FASTP2P_TRANSPORT_TCP || t->lan ||
        t->pool_blade_count > 0 || t->pool_addr_count > 1 ||
        t->tcp_mapping == FP_TCP_MAP_STABLE || c->tcp_nat.family[OP_FAM_V4].type == FP_NAT_STABLE)
        return;
    uint16_t pba_lo = 0, pba_hi = 0;
    if (detect_tcp_pba_block(c, t, &pba_lo, &pba_hi)) {
        t->tcp_own_pba_lo = pba_lo;
        t->tcp_own_pba_hi = pba_hi;
        op_ju(j, "tcpPbaLo", pba_lo);
        op_ju(j, "tcpPbaHi", pba_hi);
        if (!t->tcp_own_pba_tip1 && !t->tcp_own_pba_tip2) {
            uint16_t pts[2];
            size_t pn = 0;
            append_sample_port(pts, &pn, 2, t->mapped_port);
            append_sample_port(pts, &pn, 2, t->tcp_last_port);
            compute_pba_tips(pts, pn, pba_lo, pba_hi, &t->tcp_own_pba_tip1, &t->tcp_own_pba_tip2);
        }
        if (t->tcp_own_pba_tip1 >= pba_lo && t->tcp_own_pba_tip1 <= pba_hi)
            op_ju(j, "tcpPbaTip1", t->tcp_own_pba_tip1);
        if (t->tcp_own_pba_tip2 >= pba_lo && t->tcp_own_pba_tip2 <= pba_hi)
            op_ju(j, "tcpPbaTip2", t->tcp_own_pba_tip2);
        return;
    }
    uint16_t mlo[4] = {0}, mhi[4] = {0};
    unsigned mcnt = detect_tcp_multi_pba_blocks(c, t, mlo, mhi);
    if (mcnt >= 2u && mcnt <= 4u) {
        json_object *arr = json_object_new_array();
        if (arr) {
            for (unsigned i = 0; i < mcnt; ++i) {
                json_object_array_add(arr, json_object_new_int((int32_t)mlo[i]));
                json_object_array_add(arr, json_object_new_int((int32_t)mhi[i]));
            }
            json_object_object_add(j, "tcpMultiPba", arr);
        }
    } else if (!t->tcp_step) {
        uint8_t mod_step = 0, mod_rem = 0;
        if (detect_tcp_mod_step(c, t, &mod_step, &mod_rem)) {
            op_ju(j, "tcpModStep", mod_step);
            op_ju(j, "tcpModRem", mod_rem);
        }
    }
}
static void publish_sample_age(uint64_t sample_at, json_object *j) {
    if (!sample_at)
        return;
    uint64_t now = mono();
    uint64_t age_ms = now > sample_at ? (now - sample_at) / MS : 0;
    if (age_ms > 5000ull)
        age_ms = 5000ull;
    op_ju(j, "sampleAgeMs", age_ms);
}
static void publish_tcp_mapping(const fastp2p_client *c, tunnel *t, json_object *j) {
    uint64_t sample_at = t->tcp_sample_at ? t->tcp_sample_at : t->probes[OP_FAM_V4].last_rx;
    if (t->tcp_mapping) {
        op_ju(j, "tcpPunchMap", t->tcp_mapping);
        op_ju(j, "tcpPunchLastPort", t->tcp_last_port);
        if (t->tcp_step) {
            op_ju(j, "tcpPunchStep", (uint64_t)(int64_t)t->tcp_step);
            if (t->tcp_step_strict && abs(t->tcp_step) >= 1 && abs(t->tcp_step) <= 16)
                op_ju(j, "tcpStepStrict", 1);
        }
        if (t->tcp_rate)
            op_ju(j, "tcpPunchRate", t->tcp_rate);
        if (c->tcp_nat.family[OP_FAM_V4].addr_only_dep)
            op_ju(j, "tcpAddrOnly", 1);
        if (tcp_predict_next_port(t->tcp_mapping, t->tcp_last_port, t->tcp_step))
            op_ju(j, "tcpPunchPair", 1);
        publish_tcp_pba_if_applicable(c, t, j);
        publish_sample_age(sample_at, j);
        return;
    }
    if (t->transport != FASTP2P_TRANSPORT_TCP || !t->mapped_port)
        return;
    if (c->tcp_nat.family[OP_FAM_V4].type == FP_NAT_STABLE) {
        op_ju(j, "tcpPunchMap", FP_TCP_MAP_STABLE);
        op_ju(j, "tcpPunchLastPort", t->mapped_port);
        publish_sample_age(sample_at, j);
        return;
    }
    /* The mapping moves and no step could be measured. Publish the observation
     * anyway: the peer cannot compute our next port from it, but its spray can
     * start there. Staying silent left it aiming at the port the gateway measured,
     * which a monotone allocator passed thousands of ports ago. */
    if (t->tcp_last_port) {
        op_ju(j, "tcpPunchMap", FP_TCP_MAP_UNPREDICTABLE);
        op_ju(j, "tcpPunchLastPort", t->tcp_last_port);
        if (t->tcp_rate)
            op_ju(j, "tcpPunchRate", t->tcp_rate);
        if (c->tcp_nat.family[OP_FAM_V4].addr_only_dep)
            op_ju(j, "tcpAddrOnly", 1);
    }
    if (tcp_catalog_per_dest_hashed(&c->tcp_nat.family[OP_FAM_V4]))
        op_ju(j, "tcpDestHashed", 1);
    publish_tcp_pba_if_applicable(c, t, j);
    publish_sample_age(sample_at, j);
}
/* Hand the whole pool to the peer: the addresses this host was seen at and the port
 * intervals its observations clustered into. A peer that only ever sees one address
 * cannot aim at a mapping that lives on six; with the pool it can spray the product,
 * which is a few thousand SYNs instead of a lottery. An older peer ignores both keys and
 * keeps its single-address behaviour. */
static void publish_tcp_pool(const fastp2p_client *c, const tunnel *t, json_object *j) {
    if (t->transport != FASTP2P_TRANSPORT_TCP || t->lan)
        return;
    if (t->tcp_mapping == FP_TCP_MAP_STABLE || c->tcp_nat.family[OP_FAM_V4].type == FP_NAT_STABLE)
        return; /* one reachable address: the port is the only question, already published */
    if (t->pool_blade_count) {
        json_object *blades = json_object_new_array();
        if (blades) {
            for (unsigned i = 0; i < t->pool_blade_count && i < TCP_POOL_ADDR_MAX; ++i) {
                char text[OP_ADDR_TEXT];
                if (!t->pool_blades[i].port || op_addr_text(&t->pool_blades[i].addr, text, sizeof(text)))
                    continue;
                json_object_array_add(blades, json_object_new_string(text));
                json_object_array_add(blades, json_object_new_int((int32_t)t->pool_blades[i].port));
                json_object_array_add(blades, json_object_new_int((int32_t)t->pool_blades[i].rate));
            }
            if (json_object_array_length(blades) >= 3)
                json_object_object_add(j, "tcpPoolBlades", blades);
            else
                json_object_put(blades);
        }
    }
    if (!t->pool_addr_count || !t->pool_span_count)
        return;
    json_object *list = json_object_new_array();
    if (!list)
        return;
    for (unsigned i = 0; i < t->pool_addr_count; ++i) {
        char text[OP_ADDR_TEXT];
        if (op_addr_text(&t->pool_addrs[i], text, sizeof(text)))
            continue;
        json_object_array_add(list, json_object_new_string(text));
    }
    json_object_object_add(j, "tcpPoolAddr", list);
    json_object *spans = json_object_new_array();
    if (!spans)
        return;
    for (unsigned s = 0; s < t->pool_span_count; ++s) {
        json_object_array_add(spans, json_object_new_int((int32_t)t->pool_lo[s]));
        json_object_array_add(spans, json_object_new_int((int32_t)t->pool_hi[s]));
    }
    json_object_object_add(j, "tcpPoolSpan", spans);
    if (t->pool_dir != 0)
        op_ju(j, "tcpPoolDir", t->pool_dir > 0 ? 1 : 2);
    if (t->own_tcp_multi_subpool)
        op_ju(j, "tcpMultiSubpool", 1);
}
/* Time left until the gateway's shared start instant, in nanoseconds; zero when it
 * sent none or the instant has already passed. */
static uint64_t punch_wait_ns(const fastp2p_client *c, const tunnel *t) {
    if (t->punch_delay_set) {
        uint64_t now = mono();
        if (t->punch_fire_mono <= now)
            return 0;
        uint64_t wait = t->punch_fire_mono - now;
        return wait > 2 * NS ? 2 * NS : wait;
    }
    if (!t->punch_at)
        return 0;
    int64_t wait = (int64_t)t->punch_at - (int64_t)(wall() + (uint64_t)c->clock_delta);
    if (wait <= 0)
        return 0;
    if (wait > (int64_t)(2 * NS))
        wait = (int64_t)(2 * NS);
    return (uint64_t)wait;
}
/* The gateway sees both endpoints' TCP NAT types and a shared clock, so the role
 * and start time it assigns win over each side's local guess. */
static void learn_punch_plan(tunnel *t, json_object *j) {
    uint64_t role = op_integer(j, "punchRole");
    uint64_t at = op_integer(j, "punchAt");
    uint64_t seed = op_integer(j, "punchSeed");
    uint64_t round = op_integer(j, "punchRound");
    uint64_t peer_ret = op_integer(j, "peerReturnMs");
    uint64_t rtt_var = op_integer(j, "rttVarMs");
    uint64_t peer_pba = op_integer(j, "peerPbaSize");
    if (role == TCP_PUNCH_OPENER || role == TCP_PUNCH_DIALER)
        t->punch_role = (int)role;
    if (at)
        t->punch_at = at;
    if (op_integer(j, "punchDelaySet") == 1) {
        uint64_t delay_ms = op_integer(j, "punchDelayMs");
        if (delay_ms > 2000ull)
            delay_ms = 2000ull;
        t->punch_delay_set = 1;
        t->punch_fire_mono = mono() + delay_ms * MS;
    }
    if (peer_ret > 0)
        t->peer_return_ms = (uint16_t)(peer_ret > 2010ull ? 2010u : peer_ret);
    if (op_get(j, "rttVarMs"))
        t->rtt_var_ms = (uint16_t)(rtt_var > 1000ull ? 1000u : rtt_var);
    if (peer_pba >= 1 && peer_pba <= 65535ull)
        t->peer_pba_size = (uint16_t)peer_pba;
    if (seed) {
        t->punch_seed = (uint32_t)seed;
        t->punch_round = (unsigned)(round & 0xFFFFu);
    }
    uint64_t peer_hops = op_integer(j, "peerE2eHops");
    if (peer_hops >= 1ull && peer_hops <= 64ull)
        t->peer_e2e_hops = (uint8_t)peer_hops;
    if (op_integer(j, "sameCgnPool") == 1) {
        const char *cgn_ip = op_string(j, "cgnWanIP");
        uint64_t cgn_port = op_integer(j, "cgnWanPort");
        op_addr cgn_chk;
        if ((!cgn_ip || !*cgn_ip) && !cgn_port) {
            t->same_cgn_pool = 1u;
        } else if (cgn_ip && *cgn_ip && cgn_port >= 1ull && cgn_port <= 65535ull &&
                   !op_addr_from_text(&cgn_chk, cgn_ip, (uint16_t)cgn_port) &&
                   cgnat_addr_v4(&cgn_chk)) {
            t->same_cgn_pool = 1u;
            snprintf(t->peer_cgn_wan_ip, sizeof(t->peer_cgn_wan_ip), "%s", cgn_ip);
            t->peer_cgn_wan_port = (uint16_t)cgn_port;
        }
    }
}
static void infer_peer_pba_from_size(tunnel *t) {
    if (!t || t->peer_tcp_pba_hi > t->peer_tcp_pba_lo)
        return;
    uint16_t raw_b = t->peer_pba_size;
    if (raw_b < 1u || raw_b > NAT_PBA_MAX_SPAN)
        return;
    uint16_t b = raw_b <= 64u   ? 64u
               : raw_b <= 128u  ? 128u
               : raw_b <= 256u  ? 256u
               : raw_b <= 512u  ? 512u
               : raw_b <= 1024u ? 1024u
               : raw_b <= 2048u ? 2048u
                                : 4096u;
    int fam = t->family >= 0 && t->family < OP_FAM_COUNT ? t->family : OP_FAM_V4;
    uint16_t a1 = t->peer_tcp_last_port >= 1024u ? t->peer_tcp_last_port : 0;
    uint16_t a2 = t->remote_ports[fam] >= 1024u ? t->remote_ports[fam] : 0;
    uint16_t min_p = 0, max_p = 0;
    if (a1)
        min_p = max_p = a1;
    if (a2) {
        if (!min_p || a2 < min_p)
            min_p = a2;
        if (a2 > max_p)
            max_p = a2;
    }
    if (t->peer_pool_addr_count == 1 && t->peer_pool_span_count == 1 &&
        t->peer_pool_lo[0] >= 1024u && t->peer_pool_hi[0] >= t->peer_pool_lo[0] &&
        (unsigned)(t->peer_pool_hi[0] - t->peer_pool_lo[0]) <= 512u) {
        uint16_t plo = (uint16_t)(t->peer_pool_lo[0] + TCP_POOL_PAD);
        uint16_t phi = t->peer_pool_hi[0] > TCP_POOL_PAD
                           ? (uint16_t)(t->peer_pool_hi[0] - TCP_POOL_PAD)
                           : t->peer_pool_hi[0];
        if (plo <= phi) {
            if (!min_p || plo < min_p)
                min_p = plo;
            if (phi > max_p)
                max_p = phi;
        }
    }
    if (min_p < 1024u)
        return;
    uint32_t lo = (uint32_t)min_p & ~((uint32_t)b - 1u);
    uint32_t hi = lo + (uint32_t)b - 1u;
    if (max_p > hi) {
        if (b <= 512u) {
            uint32_t base_1000 = ((uint32_t)min_p / 1000u) * 1000u;
            if (base_1000 >= 1024u) {
                uint32_t dlo = base_1000 + (((uint32_t)min_p - base_1000) / (uint32_t)b) * (uint32_t)b;
                uint32_t dhi = dlo + (uint32_t)b - 1u;
                if (dlo >= 1024u && dhi <= 65535u && max_p <= dhi) {
                    lo = dlo;
                    hi = dhi;
                }
            }
        }
        if (max_p > hi)
            return;
    }
    if (lo >= 1024u && hi <= 65535u) {
        t->peer_tcp_pba_lo = (uint16_t)lo;
        t->peer_tcp_pba_hi = (uint16_t)hi;
    }
}
static void learn_tcp_mapping_client(const fastp2p_client *c, tunnel *t, json_object *j) {
    uint64_t mapping = op_integer(j, "tcpPunchMap");
    uint64_t port = op_integer(j, "tcpPunchLastPort");
    int64_t step = op_integer(j, "tcpPunchStep");
    uint64_t cal_at = calibrated_learned_at(c, j, mono());
    t->peer_tcp_dest_hashed = op_integer(j, "tcpDestHashed") == 1;
    t->peer_tcp_multi_subpool = op_integer(j, "tcpMultiSubpool") == 1;
    t->peer_tcp_pba_lo = t->peer_tcp_pba_hi = 0;
    t->peer_tcp_pba_tip1 = t->peer_tcp_pba_tip2 = 0;
    t->peer_multi_pba_count = 0;
    t->peer_mod_step = 0;
    t->peer_mod_rem = 0;
    {
        uint64_t pba_lo = op_integer(j, "tcpPbaLo"), pba_hi = op_integer(j, "tcpPbaHi");
        if (pba_lo >= 1024u && pba_hi <= 65535u && pba_hi > pba_lo &&
            pba_hi - pba_lo + 1u <= NAT_PBA_MAX_SPAN) {
            t->peer_tcp_pba_lo = (uint16_t)pba_lo;
            t->peer_tcp_pba_hi = (uint16_t)pba_hi;
            uint64_t tip1 = op_integer(j, "tcpPbaTip1"), tip2 = op_integer(j, "tcpPbaTip2");
            if (tip1 >= pba_lo && tip1 <= pba_hi)
                t->peer_tcp_pba_tip1 = (uint16_t)tip1;
            if (tip2 >= pba_lo && tip2 <= pba_hi && tip2 != tip1)
                t->peer_tcp_pba_tip2 = (uint16_t)tip2;
        }
        json_object *mpba = json_object_object_get(j, "tcpMultiPba");
        if (mpba && json_object_is_type(mpba, json_type_array)) {
            unsigned len = (unsigned)json_object_array_length(mpba);
            if (len >= 4u && len <= 8u && (len & 1u) == 0u) {
                unsigned cnt = len / 2u;
                int ok = 1;
                for (unsigned i = 0; i < cnt; ++i) {
                    int64_t lo = json_object_get_int64(json_object_array_get_idx(mpba, i * 2u));
                    int64_t hi = json_object_get_int64(json_object_array_get_idx(mpba, i * 2u + 1u));
                    if (lo < 1024 || hi > 65535 || hi <= lo || (hi - lo + 1) > 1024) {
                        ok = 0;
                        break;
                    }
                    t->peer_multi_pba_lo[i] = (uint16_t)lo;
                    t->peer_multi_pba_hi[i] = (uint16_t)hi;
                }
                if (ok)
                    t->peer_multi_pba_count = (uint8_t)cnt;
            }
        }
        uint64_t mstep = op_integer(j, "tcpModStep");
        uint64_t mrem = op_integer(j, "tcpModRem");
        if (mstep >= 2ull && mstep <= 64ull && mrem < mstep) {
            t->peer_mod_step = (uint8_t)mstep;
            t->peer_mod_rem = (uint8_t)mrem;
        }
    }
    /* The peer publishes the step its own allocator showed whether or not we asked for an
     * immediate punch. Gating the read on that flag threw the numbers away, so the punch
     * strategy could never pick the predicted window and every symmetric peer fell back to
     * random spraying - a lottery against 65535 ports. */
    if (mapping >= FP_TCP_MAP_STABLE && mapping <= FP_TCP_MAP_UNPREDICTABLE &&
        port > 0 && port <= 65535) {
        t->peer_tcp_mapping = (unsigned)mapping;
        t->peer_tcp_last_port = (uint16_t)port;
        t->peer_tcp_pair = op_integer(j, "tcpPunchPair") == 1;
        t->peer_tcp_addr_only = op_integer(j, "tcpAddrOnly") == 1;
        t->peer_tcp_step_strict = 0;
        /* The step the peer measured on its own allocator: the next allocation it
         * makes towards us is this far from its last sample. */
        if (step >= -4096 && step <= 4096 && step != 0) {
            t->peer_tcp_step = (int)step;
            if (op_integer(j, "tcpStepStrict") == 1 && abs((int)step) >= 1 && abs((int)step) <= 16)
                t->peer_tcp_step_strict = 1;
        }
        uint64_t rate = op_integer(j, "tcpPunchRate");
        if (rate > 0 && rate <= TCP_DRIFT_RATE_MAX) {
            t->peer_tcp_rate = (unsigned)rate;
            t->peer_tcp_learned_at = cal_at;
        } else {
            t->peer_tcp_rate = 0;
            t->peer_tcp_learned_at = 0;
        }
    }
    infer_peer_pba_from_size(t);
    /* The pool the peer measured for itself. Anything malformed is dropped whole rather
     * than half-read: a spray aimed at half a pool is a burst nobody benefits from. */
    t->peer_blade_count = 0;
    t->peer_blades_at = 0;
    json_object *blades = json_object_object_get(j, "tcpPoolBlades");
    if (blades && json_object_is_type(blades, json_type_array)) {
        unsigned nb = (unsigned)json_object_array_length(blades);
        if (nb >= 3 && (nb % 3u) == 0 && nb / 3u <= TCP_POOL_ADDR_MAX) {
            unsigned count = nb / 3u;
            tcp_blade parsed[TCP_POOL_ADDR_MAX] = {0};
            int valid = 1;
            for (unsigned i = 0; i < count; ++i) {
                json_object *ip_j = json_object_array_get_idx(blades, i * 3u);
                json_object *port_j = json_object_array_get_idx(blades, i * 3u + 1u);
                json_object *rate_j = json_object_array_get_idx(blades, i * 3u + 2u);
                const char *text = ip_j ? json_object_get_string(ip_j) : NULL;
                int64_t bport = port_j ? json_object_get_int64(port_j) : 0;
                int64_t brate = rate_j ? json_object_get_int64(rate_j) : -1;
                if (!text || bport < 1 || bport > 65535 || brate < 0 ||
                    brate > (int64_t)TCP_BLADE_RATE_MAX ||
                    op_addr_from_text(&parsed[i].addr, text, (uint16_t)bport)) {
                    valid = 0;
                    break;
                }
                parsed[i].port = (uint16_t)bport;
                parsed[i].rate = (uint16_t)brate;
            }
            if (valid) {
                for (unsigned i = 0; i < count; ++i) {
                    parsed[i].at = cal_at;
                    t->peer_blades[i] = parsed[i];
                }
                t->peer_blade_count = count;
                t->peer_blades_at = cal_at;
            }
        }
    }
    t->peer_pool_addr_count = 0;
    t->peer_pool_span_count = 0;
    t->peer_pool_dir = 0;
    t->peer_pool_learned_at = 0;
    uint64_t pdir = op_integer(j, "tcpPoolDir");
    if (pdir == 1)
        t->peer_pool_dir = 1;
    else if (pdir == 2)
        t->peer_pool_dir = -1;
    json_object *addrs = json_object_object_get(j, "tcpPoolAddr");
    json_object *spans = json_object_object_get(j, "tcpPoolSpan");
    if (!addrs || !spans || !json_object_is_type(addrs, json_type_array) ||
        !json_object_is_type(spans, json_type_array)) {
        for (unsigned i = 0; i < t->peer_blade_count; ++i)
            t->peer_pool_addrs[t->peer_pool_addr_count++] = t->peer_blades[i].addr;
        return;
    }
    unsigned na = (unsigned)json_object_array_length(addrs);
    unsigned ns = (unsigned)json_object_array_length(spans);
    if (!na || na > TCP_POOL_ADDR_MAX || ns < 2 || (ns & 1u) || ns / 2 > TCP_POOL_SPAN_MAX) {
        for (unsigned i = 0; i < t->peer_blade_count; ++i)
            t->peer_pool_addrs[t->peer_pool_addr_count++] = t->peer_blades[i].addr;
        return;
    }
    for (unsigned i = 0; i < na; ++i) {
        const char *text = json_object_get_string(json_object_array_get_idx(addrs, i));
        if (!text || op_addr_from_text(&t->peer_pool_addrs[i], text, 1)) {
            for (unsigned b = 0; b < t->peer_blade_count; ++b)
                t->peer_pool_addrs[t->peer_pool_addr_count++] = t->peer_blades[b].addr;
            return;
        }
    }
    unsigned total = 0;
    for (unsigned s = 0; s < ns / 2; ++s) {
        int64_t lo = json_object_get_int64(json_object_array_get_idx(spans, s * 2));
        int64_t hi = json_object_get_int64(json_object_array_get_idx(spans, s * 2 + 1));
        if (lo < 1 || hi > 65535 || lo > hi) {
            for (unsigned b = 0; b < t->peer_blade_count; ++b)
                t->peer_pool_addrs[t->peer_pool_addr_count++] = t->peer_blades[b].addr;
            return;
        }
        t->peer_pool_lo[s] = (uint16_t)lo;
        t->peer_pool_hi[s] = (uint16_t)hi;
        total += (unsigned)(hi - lo + 1);
    }
    /* A peer that publishes more than the budget gets the budget, not the pool: the spray
     * is a burst on a shared link and cannot be refused once started. */
    if (total * na > TCP_POOL_TARGET_MAX) {
        for (unsigned b = 0; b < t->peer_blade_count; ++b)
            t->peer_pool_addrs[t->peer_pool_addr_count++] = t->peer_blades[b].addr;
        return;
    }
    t->peer_pool_addr_count = na;
    t->peer_pool_span_count = ns / 2;
    if (t->peer_pool_addr_count == 1 && t->peer_pool_span_count >= 1) {
        t->peer_pool_learned_at = cal_at;
        if (t->peer_pool_dir == 0 && t->peer_pool_span_count <= 2 && t->peer_tcp_last_port) {
            uint16_t lo0 = t->peer_pool_lo[0], hi0 = t->peer_pool_hi[0];
            if (t->peer_tcp_last_port >= lo0 && t->peer_tcp_last_port <= hi0) {
                unsigned fwd = (unsigned)(hi0 - t->peer_tcp_last_port);
                unsigned bwd = (unsigned)(t->peer_tcp_last_port - lo0);
                if (fwd >= 80u && fwd > bwd + 24u)
                    t->peer_pool_dir = 1;
                else if (bwd >= 80u && bwd > fwd + 24u)
                    t->peer_pool_dir = -1;
            }
        }
    }
    for (unsigned b = 0; b < t->peer_blade_count && t->peer_pool_addr_count < TCP_POOL_ADDR_MAX; ++b) {
        int seen = 0;
        for (unsigned i = 0; i < t->peer_pool_addr_count; ++i)
            if (same_host(&t->peer_pool_addrs[i], &t->peer_blades[b].addr)) {
                seen = 1;
                break;
            }
        if (!seen)
            t->peer_pool_addrs[t->peer_pool_addr_count++] = t->peer_blades[b].addr;
    }
    infer_peer_pba_from_size(t);
}
static inline void learn_tcp_mapping(tunnel *t, json_object *j) {
    learn_tcp_mapping_client(NULL, t, j);
}
/* Offer the peer a window to spray when our own mapping shifts per destination.
 * Both roles publish it: the responder used to be the only one, which left a
 * symmetric peer that happened to open the connection with no window at all and
 * therefore no way to be reached. A cone mapping publishes nothing, because the
 * port it already published is the port it will answer on. */
static int udp_witness_pba_bounds(const fastp2p_client *c, const char *mapped_ip,
                                  uint16_t anchor, uint16_t *lo_out, uint16_t *hi_out,
                                  int *wide_out) {
    if (wide_out)
        *wide_out = 0;
    if (!c || c->udp_pool_witness_count < 2u)
        return 0;
    op_addr want_ip = {0};
    int have_want = mapped_ip && mapped_ip[0] && !op_addr_from_text(&want_ip, mapped_ip, 0);
    op_addr first_ip = {0};
    uint16_t wmin = 0, wmax = 0;
    unsigned wn = 0;
    for (unsigned i = 0; i < c->udp_pool_witness_count && i < FP_TCP_PROBE_MAX; ++i) {
        if (!c->udp_pool_witness_mapped[i].len)
            continue;
        if (!first_ip.len)
            first_ip = c->udp_pool_witness_mapped[i];
        else if (!same_host(&c->udp_pool_witness_mapped[i], &first_ip))
            return 0;
        if (have_want && !same_host(&c->udp_pool_witness_mapped[i], &want_ip))
            return 0;
        uint16_t p = op_addr_port(&c->udp_pool_witness_mapped[i]);
        if (p < 1024u)
            continue;
        if (!wn)
            wmin = wmax = p;
        else {
            if (p < wmin) wmin = p;
            if (p > wmax) wmax = p;
        }
        ++wn;
    }
    if (wn >= 2u && (uint32_t)wmax - (uint32_t)wmin >= NAT_PBA_MAX_SPAN) {
        if (wide_out)
            *wide_out = 1;
        return 0;
    }
    if (wn < 6u || wmin < 1024u)
        return 0;
    uint16_t emin = wmin, emax = wmax;
    if (anchor >= 1024u) {
        if (anchor < emin) emin = anchor;
        if (anchor > emax) emax = anchor;
    }
    uint32_t span = (uint32_t)emax - (uint32_t)emin;
    if (span >= NAT_PBA_MAX_SPAN)
        return 0;
    if (span >= 512u) {
        if (wn < 8u)
            return 0;
        uint32_t wb = span < 1024u ? 1024u : (span < 2048u ? 2048u : 4096u);
        uint32_t wlo = (uint32_t)emin & ~(wb - 1u);
        uint32_t whi = wlo + wb - 1u;
        if (wlo < 1024u || whi > 65535u || emax > whi)
            return 0;
        *lo_out = (uint16_t)wlo;
        *hi_out = (uint16_t)whi;
        return 1;
    }
    uint32_t B = (span < 56u && wn >= 12u) ? 64u
               : (span < 128u)             ? 128u
               : (span < 256u)             ? 256u
                                           : 512u;
    uint32_t blo = (uint32_t)emin & ~(B - 1u);
    uint32_t bhi = blo + B - 1u;
    int bfit = (blo >= 1024u && bhi <= 65535u && emax <= bhi);
    uint32_t base_1000 = ((uint32_t)emin / 1000u) * 1000u;
    uint32_t dlo = 0, dhi = 0;
    int dfit = 0;
    if (base_1000 >= 1024u) {
        dlo = base_1000 + (((uint32_t)emin - base_1000) / B) * B;
        dhi = dlo + B - 1u;
        dfit = (dlo >= 1024u && dhi <= 65535u && emax <= dhi);
    }
    uint32_t lo, hi;
    if (dfit && (!bfit || (dlo == base_1000 && blo < base_1000 && (uint32_t)emin - dlo <= 16u))) {
        lo = dlo;
        hi = dhi;
    } else if (bfit) {
        lo = blo;
        hi = bhi;
    } else {
        uint32_t pad = (B - 1u - span) / 2u;
        lo = (uint32_t)emin > 1024u + pad ? (uint32_t)emin - pad : 1024u;
        if (lo + B - 1u > 65535u)
            lo = 65536u - B;
        hi = lo + B - 1u;
    }
    *lo_out = (uint16_t)lo;
    *hi_out = (uint16_t)hi;
    return 1;
}
static void udp_split_eim_append_port(uint16_t ports[4], unsigned *cnt, uint16_t port) {
    if (!ports || !cnt || port < 1024u || *cnt >= 4u)
        return;
    for (unsigned i = 0; i < *cnt; ++i)
        if (ports[i] == port)
            return;
    ports[(*cnt)++] = port;
}
static int udp_probe_is_split_eim(const fastp2p_client *c, const nat_probe *p) {
    if (!c || !p || !p->udp_ports[0])
        return 0;
    uint16_t uniq[UDP_MAPPING_SAMPLES] = {0};
    unsigned nu = 0, answered = 0, dup_hits = 0;
    uint32_t ip0 = p->udp_ips[0];
    int saw_local = 0;
    for (int i = 0; i < UDP_MAPPING_SAMPLES; ++i) {
        uint16_t up = p->udp_ports[i];
        if (up < 1024u)
            continue;
        if (ip0 && p->udp_ips[i] && p->udp_ips[i] != ip0)
            return 0;
        ++answered;
        if (p->local_port >= 1024u && up == p->local_port)
            saw_local = 1;
        int seen = 0;
        for (unsigned k = 0; k < nu; ++k) {
            if (uniq[k] == up) {
                ++dup_hits;
                seen = 1;
                break;
            }
            if (abs((int)up - (int)uniq[k]) <= 256)
                return 0; /* sequential or compact-PBA stepping, not Split-EIM */
        }
        if (!seen && nu < UDP_MAPPING_SAMPLES)
            uniq[nu++] = up;
    }
    if (answered < 3u || nu < 2u || nu > 3u || dup_hits == 0u)
        return 0;
    return saw_local || c->tcp_nat.family[OP_FAM_V4].type == FP_NAT_STABLE;
}
static int detect_udp_pba_block(const fastp2p_client *c, const tunnel *t,
                                uint16_t *lo_out, uint16_t *hi_out) {
    if (!c || !t || t->udp_pool_blade_count > 0)
        return 0;
    if (c->udp_split_eim || c->udp_multi_pool_seq || c->udp_multi_pool_half_seq || c->udp_dest_hashed)
        return 0;
    if (c->tcp_pba_env_wide && t->mapped_ip[0] && !strcmp(c->tcp_pba_env_ip, t->mapped_ip))
        return 0;
    if (!t->mapped_ip[0] || !c->udp_dq_ip[0] || !strcmp(c->udp_dq_ip, t->mapped_ip)) {
        uint16_t qmin = 0, qmax = 0;
        unsigned qn = 0;
        for (unsigned q = 0; q < DQ_QUEUE_MAX; ++q) {
            uint16_t qp = c->udp_dq_port[q];
            if (qp < 1024u)
                continue;
            if (!qn)
                qmin = qmax = qp;
            else {
                if (qp < qmin) qmin = qp;
                if (qp > qmax) qmax = qp;
            }
            ++qn;
        }
        if (qn >= 2u && (uint32_t)qmax - (uint32_t)qmin >= NAT_PBA_MAX_SPAN)
            return 0;
    }
    int witness_wide = 0;
    if (udp_witness_pba_bounds(c, t->mapped_ip, t->mapped_port, lo_out, hi_out, &witness_wide))
        return 1;
    if (witness_wide)
        return 0;
    if (tcp_pba_env_bounds(c, t->mapped_ip, t->mapped_port, lo_out, hi_out))
        return 1;
    uint16_t fresh[1 + UDP_MAPPING_SAMPLES + UDP_AUX_PROBES];
    size_t fn = 0;
    append_sample_port(fresh, &fn, sizeof(fresh) / sizeof(fresh[0]), t->mapped_port);
    const nat_probe *p = &t->probes[OP_FAM_V4];
    for (int i = 0; i < UDP_MAPPING_SAMPLES; ++i)
        append_sample_port(fresh, &fn, sizeof(fresh) / sizeof(fresh[0]), p->udp_ports[i]);
    for (int k = 0; k < UDP_AUX_PROBES; ++k)
        append_sample_port(fresh, &fn, sizeof(fresh) / sizeof(fresh[0]), p->udp_aux_ports[k]);
    fp_tcp_port_model model;
    if (fn >= 4 && fp_tcp_classify_ports(fresh, fn, 0, &model) == 0 &&
        pba_anchor_bounds(&model, t->mapped_port, lo_out, hi_out))
        return 1;
    uint64_t now = mono();
    int startup_fresh = !c->started_mono || (now >= c->started_mono && now - c->started_mono <= 60 * NS);
    uint16_t uports[16];
    size_t un = 0;
    for (size_t i = 0; i < fn; ++i)
        append_sample_port(uports, &un, 16, fresh[i]);
    if (startup_fresh &&
        (!t->mapped_ip[0] || !c->ip[OP_FAM_V4][0] || !strcmp(t->mapped_ip, c->ip[OP_FAM_V4]))) {
        append_sample_port(uports, &un, 16, c->nat[OP_FAM_V4].port);
        append_sample_port(uports, &un, 16, c->nat[OP_FAM_V4].second);
        append_sample_port(uports, &un, 16, c->nat[OP_FAM_V4].port2);
    }
    if (un >= 4 && fp_tcp_classify_ports(uports, un, 0, &model) == 0 &&
        pba_anchor_bounds(&model, t->mapped_port, lo_out, hi_out))
        return 1;
    if (startup_fresh && fn < 4 &&
        (!t->mapped_ip[0] || !c->ip[OP_FAM_V4][0] || !strcmp(t->mapped_ip, c->ip[OP_FAM_V4]))) {
        uint16_t startup[4];
        size_t sn = 0;
        append_sample_port(startup, &sn, 4, c->nat[OP_FAM_V4].port);
        append_sample_port(startup, &sn, 4, c->nat[OP_FAM_V4].second);
        append_sample_port(startup, &sn, 4, c->nat[OP_FAM_V4].port2);
        for (size_t i = 0; i < fn && sn < 4; ++i)
            append_sample_port(startup, &sn, 4, fresh[i]);
        if (sn >= 4 && fp_tcp_classify_ports(startup, sn, 0, &model) == 0 &&
            pba_anchor_bounds(&model, t->mapped_port, lo_out, hi_out))
            return 1;
    }
    return detect_catalog_pba_block(c, t->mapped_ip, t->mapped_port, lo_out, hi_out);
}
static unsigned detect_udp_multi_pba_blocks(const fastp2p_client *c, const tunnel *t,
                                            uint16_t lo_out[4], uint16_t hi_out[4]) {
    if (!c || !t || !t->mapped_ip[0] || t->udp_pool_blade_count > 0 || c->udp_split_eim)
        return 0;
    op_addr own_v4 = {0};
    if (op_addr_from_text(&own_v4, t->mapped_ip, 0))
        return 0;
    uint16_t ports[96];
    size_t n = 0;
    for (unsigned i = 0; i < c->udp_pool_witness_count && i < FP_TCP_PROBE_MAX; ++i) {
        if (!c->udp_pool_witness_mapped[i].len)
            continue;
        if (!same_host(&c->udp_pool_witness_mapped[i], &own_v4))
            return 0;
        append_sample_port(ports, &n, 96, op_addr_port(&c->udp_pool_witness_mapped[i]));
    }
    if ((c->nat[OP_FAM_V4].observed.len && same_host(&c->nat[OP_FAM_V4].observed, &own_v4)) ||
        (c->ip[OP_FAM_V4][0] && !strcmp(c->ip[OP_FAM_V4], t->mapped_ip))) {
        append_sample_port(ports, &n, 96, c->nat[OP_FAM_V4].port);
        append_sample_port(ports, &n, 96, c->nat[OP_FAM_V4].second);
        append_sample_port(ports, &n, 96, c->nat[OP_FAM_V4].port2);
    }
    append_sample_port(ports, &n, 96, t->mapped_port);
    for (int i = 0; i < UDP_MAPPING_SAMPLES; ++i)
        append_sample_port(ports, &n, 96, t->probes[OP_FAM_V4].udp_ports[i]);
    for (int k = 0; k < UDP_AUX_PROBES; ++k)
        append_sample_port(ports, &n, 96, t->probes[OP_FAM_V4].udp_aux_ports[k]);
    size_t udp_n = n;
    if (udp_n < 8u)
        return 0;
    uint16_t tports[64];
    size_t tn = collect_own_tcp_ports(c, NULL, t->mapped_ip, tports);
    for (size_t i = 0; i < tn; ++i)
        append_sample_port(ports, &n, 96, tports[i]);
    int multiseq = c->udp_multi_pool_seq || c->udp_multi_pool_half_seq;
    /* If UDP was marked wide dest-hashed or multi-queue sequential, require >= 4 independent
     * TCP ports on the same IP landing inside the exact same <= 4 blocks so non-PBA pools never trigger. */
    if ((c->udp_dest_hashed || multiseq) && tn < 4u)
        return 0;
    unsigned bcnt = detect_multi_pba_blocks_from_ports(ports, n,
                                                       (c->udp_dest_hashed || multiseq) ? 14u : 10u,
                                                       (c->udp_dest_hashed || multiseq) ? 14u : 12u,
                                                       lo_out, hi_out);
    if (bcnt && multiseq && (unsigned)(hi_out[0] - lo_out[0] + 1u) > 256u)
        return 0;
    return bcnt;
}
static int announce_sym_window(fastp2p_client *c, tunnel *t, json_object *j, int family) {
    t->udp_own_addr_only = 0;
    t->own_udp_split_eim = 0;
    t->own_sym_dual_seq = 0;
    t->own_sym_alt_base = 0;
    t->own_udp_escalated = 0;
    t->own_udp_seq_q_count = 0;
    t->udp_own_pba_lo = t->udp_own_pba_hi = 0;
    if (!t->udp_sample_at) {
        t->udp_own_pba_tip1 = t->udp_own_pba_tip2 = 0;
        t->own_udp_split_eim_count = 0;
    }
    if (t->transport != FASTP2P_TRANSPORT_QUIC || t->lan || t->relay_wait || !t->mapped_port)
        return 0;
    int index = family >= 0 && family < OP_FAM_COUNT ? family : OP_FAM_V4;
    if (index == OP_FAM_V4 && t->udp_pool_blade_count == 0 &&
        (c->udp_split_eim || udp_probe_is_split_eim(c, &t->probes[OP_FAM_V4]))) {
        uint16_t eim_p[4] = {0};
        unsigned eim_n = 0;
        udp_split_eim_append_port(eim_p, &eim_n, t->mapped_port);
        for (int i = 0; i < UDP_MAPPING_SAMPLES; ++i)
            udp_split_eim_append_port(eim_p, &eim_n, t->probes[OP_FAM_V4].udp_ports[i]);
        for (unsigned i = 0; i < t->own_udp_split_eim_count && i < 4u; ++i)
            udp_split_eim_append_port(eim_p, &eim_n, t->own_udp_split_eim_ports[i]);
        memcpy(t->own_udp_split_eim_ports, eim_p, sizeof(eim_p));
        t->own_udp_split_eim_count = eim_n;
        t->own_udp_split_eim = 1;
        t->udp_own_addr_only = 1;
        t->own_sym_alt_base = eim_n >= 2u ? eim_p[1] : 0;
        c->udp_prev_self_pkts = 0;
        op_ju(j, "symBase", t->mapped_port);
        op_ju(j, "symCount", SYM_WINDOW_HARD);
        op_ju(j, "symUp", 1);
        op_ju(j, "symSplit", 1);
        if (t->own_sym_alt_base)
            op_ju(j, "symAltBase", t->own_sym_alt_base);
        op_ju(j, "udpAddrOnly", 1);
        op_ju(j, "udpSplitEim", 1);
        if (eim_n >= 1u) {
            json_object *ep = json_object_new_array();
            if (ep) {
                for (unsigned i = 0; i < eim_n; ++i)
                    json_object_array_add(ep, json_object_new_int((int32_t)eim_p[i]));
                json_object_object_add(j, "udpSplitEimPorts", ep);
            }
        }
        publish_sample_age(t->udp_sample_at ? t->udp_sample_at : t->probes[index].last_rx, j);
        return 2;
    }
    int kind = sym_window_kind(c->nat[index].type);
    if (!kind)
        return 0;
    int rate_up = c->nat[index].type == NAT_EASY_SYM_DEC ? 0 : 1;
    uint16_t seq_alt = 0;
    int own_dual_seq = 0;
    int dq_had_prior = (c->udp_dq_at[0] != 0 || c->udp_dq_at[1] != 0);
    if (index == OP_FAM_V4 && c->udp_multi_pool_half_seq && !c->udp_dest_hashed) {
        int hi_port = t->mapped_port >= 33000u;
        for (int i = 0; !hi_port && i < UDP_MAPPING_SAMPLES; ++i)
            if (t->probes[index].udp_ports[i] >= 33000u)
                hi_port = 1;
        for (int k = 0; !hi_port && k < UDP_AUX_PROBES; ++k)
            if (t->probes[index].udp_aux_ports[k] >= 33000u)
                hi_port = 1;
        if (hi_port) {
            c->udp_multi_pool_half_seq = 0;
            if (c->udp_multi_pool_seq) {
                c->udp_dq_half = 2;
            } else {
                c->udp_dest_hashed = 1;
                c->udp_easy_escalated = 1;
                memset(c->udp_dq_port, 0, sizeof(c->udp_dq_port));
                memset(c->udp_dq_at, 0, sizeof(c->udp_dq_at));
                c->udp_dq_rate = 0;
                dq_had_prior = 0;
            }
        }
    }
    if (index == OP_FAM_V4 && t->udp_pool_blade_count == 0 && t->mapped_port) {
        uint64_t now = mono();
        unsigned saved_self_pkts = c->udp_prev_self_pkts;
        seq_alt = udp_dq_remember_and_alt(c, t, rate_up, now, saved_self_pkts, &own_dual_seq);
        uint64_t srv_ms = t->probes[index].udp_server_ms[0];
        uint64_t prev_t = c->udp_prev_at, cur_t = now;
        if (srv_ms > 0 && c->udp_prev_server_ms > 0 && srv_ms > c->udp_prev_server_ms) {
            prev_t = c->udp_prev_server_ms * MS;
            cur_t = srv_ms * MS;
        }
        if (t->mapped_ip[0] && strcmp(c->udp_alt_ip, t->mapped_ip)) {
            c->udp_alt_port = 0;
            c->udp_alt_at = 0;
            snprintf(c->udp_alt_ip, sizeof(c->udp_alt_ip), "%s", t->mapped_ip);
        }
        if (c->udp_prev_port && c->udp_prev_at && now > c->udp_prev_at &&
            now - c->udp_prev_at <= 120 * NS &&
            abs((int)t->mapped_port - (int)c->udp_prev_port) >= 2 * SYM_WINDOW_HARD) {
            c->udp_alt_port = c->udp_prev_port;
            c->udp_alt_at = c->udp_prev_at;
        }
        if (kind == 1 &&
            udp_own_port_jumped(c->udp_prev_port, prev_t, rate_up, t->mapped_port, cur_t))
            c->udp_easy_escalated = 1;
        if (own_dual_seq && dq_had_prior)
            c->udp_bg_rate = c->udp_dq_rate;
        else
            c->udp_bg_rate = udp_own_rate_update(c->udp_prev_port, prev_t,
                                                 c->udp_prev_self_pkts, rate_up,
                                                 t->mapped_port, cur_t, c->udp_bg_rate);
        c->udp_prev_port = t->mapped_port;
        c->udp_prev_at = now;
        c->udp_prev_server_ms = srv_ms;
        c->udp_prev_self_pkts = 0;
    }
    int fast_escalate = index == OP_FAM_V4 && udp_easy_should_escalate(c);
    int keep_multiseq = own_dual_seq && !c->udp_dest_hashed &&
                        (dq_had_prior || c->udp_multi_pool_half_seq || c->udp_multi_pool_seq);
    if ((fast_escalate && !keep_multiseq) || c->udp_dest_hashed) {
        own_dual_seq = 0;
        seq_alt = 0;
        t->own_udp_seq_q_count = 0;
    }
    t->own_sym_dual_seq = own_dual_seq;
    t->own_udp_escalated = fast_escalate;
    int allow_alt = !fast_escalate || keep_multiseq;
    uint16_t alternate = index == OP_FAM_V4 ? udp_alternate_mapping(&t->probes[index]) : 0;
    if (!alternate && own_dual_seq && seq_alt && allow_alt)
        alternate = seq_alt;
    if (!alternate && index == OP_FAM_V4 &&
        c->nat[index].type == NAT_HARD_SYM && c->udp_alt_port && c->udp_alt_at &&
        mono() >= c->udp_alt_at && mono() - c->udp_alt_at <= 120 * NS &&
        abs((int)c->udp_alt_port - (int)t->mapped_port) >= 2 * SYM_WINDOW_HARD)
        alternate = c->udp_alt_port;
    int native_split = (c->nat[index].type == NAT_HARD_SYM) ||
                       (alternate && allow_alt);
    /* udp_alternate_mapping() decides the dual-base shape; fast-drifting,
     * multi-queue, or previously failed Easy-Sym mappings escalate to
     * birthday-paradox kind 2 while keeping directional symSplit=0 via symEscalated=1. */
    if (alternate && allow_alt) {
        kind = 2;
        t->own_sym_alt_base = alternate;
        op_ju(j, "symAltBase", alternate);
    } else if (kind == 1 && index == OP_FAM_V4 &&
               (fast_escalate || own_dual_seq || udp_probe_exceeds_easy_window(&t->probes[index]))) {
        kind = 2;
        op_ju(j, "symEscalated", 1);
    }
    if (own_dual_seq) {
        op_ju(j, "symDualSeq", 1);
        if (seq_alt)
            op_ju(j, "symSeqAlt", seq_alt);
        if (t->own_udp_seq_q_count >= 2u) {
            json_object *sq = json_object_new_array();
            if (sq) {
                for (unsigned q = 0; q < t->own_udp_seq_q_count && q < DQ_QUEUE_MAX; ++q)
                    json_object_array_add(sq, json_object_new_int((int32_t)t->own_udp_seq_q[q]));
                json_object_object_add(j, "symSeqQueues", sq);
            }
        }
    }
    op_ju(j, "symBase", t->mapped_port);
    op_ju(j, "symCount", kind == 1 ? SYM_WINDOW_MAX : SYM_WINDOW_HARD);
    op_ju(j, "symUp", rate_up);
    if (native_split)
        op_ju(j, "symSplit", 1);
    {
        unsigned pub_rate = (own_dual_seq && dq_had_prior) ? c->udp_dq_rate : c->udp_bg_rate;
        if (index == OP_FAM_V4 && t->udp_pool_blade_count == 0 && pub_rate > 0)
            op_ju(j, "symRate", pub_rate);
    }
    if (t->udp_pool_blade_count > 0) {
        json_object *ublades = json_object_new_array();
        if (ublades) {
            for (unsigned i = 0; i < t->udp_pool_blade_count && i < TCP_POOL_ADDR_MAX; ++i) {
                char text[OP_ADDR_TEXT];
                if (!t->udp_pool_blades[i].port ||
                    op_addr_text(&t->udp_pool_blades[i].addr, text, sizeof(text)))
                    continue;
                json_object_array_add(ublades, json_object_new_string(text));
                json_object_array_add(ublades, json_object_new_int((int32_t)t->udp_pool_blades[i].port));
                json_object_array_add(ublades, json_object_new_int((int32_t)t->udp_pool_blades[i].rate));
            }
            if (json_object_array_length(ublades) >= 3)
                json_object_object_add(j, "udpPoolBlades", ublades);
            else
                json_object_put(ublades);
        }
    }
    if (index == OP_FAM_V4) {
        if (c->nat[OP_FAM_V4].udp_addr_only == 1) {
            t->udp_own_addr_only = 1;
            op_ju(j, "udpAddrOnly", 1);
        }
        uint16_t pba_lo = 0, pba_hi = 0;
        int has_own_pba = !c->udp_dest_hashed && detect_udp_pba_block(c, t, &pba_lo, &pba_hi);
        int own_compact_pba = has_own_pba &&
                              (unsigned)(pba_hi - pba_lo + 1u) >= 64u &&
                              (unsigned)(pba_hi - pba_lo + 1u) <= 512u &&
                              !c->udp_multi_pool_seq && !c->udp_multi_pool_half_seq;
        if (own_compact_pba && t->own_sym_dual_seq) {
            t->own_sym_dual_seq = 0;
            t->own_udp_seq_q_count = 0;
            json_object_object_del(j, "symDualSeq");
            json_object_object_del(j, "symSeqAlt");
            json_object_object_del(j, "symSeqQueues");
        }
        if (c->udp_dest_hashed ||
            (c->udp_easy_fail_streak > 0 && !keep_multiseq && !own_compact_pba)) {
            op_ju(j, "udpDestHashed", 1);
            if (!t->udp_sample_at)
                t->own_udp_hashed_pool_count = 0;
            uint16_t cand[1 + UDP_MAPPING_SAMPLES + UDP_AUX_PROBES];
            unsigned nc = 0;
            if (t->mapped_port >= 1024u)
                cand[nc++] = t->mapped_port;
            for (int i = 0; i < UDP_MAPPING_SAMPLES; ++i)
                if (t->probes[index].udp_ports[i] >= 1024u)
                    cand[nc++] = t->probes[index].udp_ports[i];
            for (int k = 0; k < UDP_AUX_PROBES; ++k)
                if (t->probes[index].udp_aux_ports[k] >= 1024u)
                    cand[nc++] = t->probes[index].udp_aux_ports[k];
            for (unsigned ci = 0; ci < nc; ++ci) {
                uint16_t cp = cand[ci];
                int hit = -1;
                for (unsigned k = 0; k < t->own_udp_hashed_pool_count; ++k) {
                    if (abs((int)cp - (int)t->own_udp_hashed_pools[k]) < 128) {
                        if (cp > t->own_udp_hashed_pools[k])
                            t->own_udp_hashed_pools[k] = cp;
                        hit = (int)k;
                        break;
                    }
                }
                if (hit < 0 && t->own_udp_hashed_pool_count < TCP_POOL_ADDR_MAX)
                    t->own_udp_hashed_pools[t->own_udp_hashed_pool_count++] = cp;
            }
            if (c->udp_pool_witness_count > 0u && c->udp_pool_witness_at > 0u &&
                t->own_udp_hashed_pool_count < TCP_POOL_ADDR_MAX) {
                uint64_t now_w = mono();
                if (now_w >= c->udp_pool_witness_at && now_w - c->udp_pool_witness_at <= 60 * NS) {
                    op_addr want_v4 = {0};
                    int have_want = t->mapped_ip[0] && !op_addr_from_text(&want_v4, t->mapped_ip, 0);
                    double dt_s = (double)(now_w - c->udp_pool_witness_at) / (double)NS;
                    uint32_t w_drift = (uint32_t)((double)c->udp_bg_rate * dt_s + 0.5);
                    if (w_drift > 256u)
                        w_drift = 256u;
                    for (unsigned wi = 0; wi < c->udp_pool_witness_count && wi < FP_TCP_PROBE_MAX &&
                                          t->own_udp_hashed_pool_count < TCP_POOL_ADDR_MAX;
                         ++wi) {
                        if (!c->udp_pool_witness_mapped[wi].len)
                            continue;
                        if (have_want && !same_host(&c->udp_pool_witness_mapped[wi], &want_v4))
                            continue;
                        uint16_t wp_raw = op_addr_port(&c->udp_pool_witness_mapped[wi]);
                        if (wp_raw < 1024u)
                            continue;
                        uint16_t wp = w_drift ? tcp_port_wrap_add(wp_raw, (int32_t)w_drift) : wp_raw;
                        int near_existing = 0;
                        for (unsigned k = 0; k < t->own_udp_hashed_pool_count; ++k) {
                            if (abs((int)wp - (int)t->own_udp_hashed_pools[k]) < 128) {
                                near_existing = 1;
                                break;
                            }
                        }
                        if (!near_existing)
                            t->own_udp_hashed_pools[t->own_udp_hashed_pool_count++] = wp;
                    }
                }
            }
            if (t->own_udp_hashed_pool_count >= 1u) {
                json_object *hp = json_object_new_array();
                if (hp) {
                    for (unsigned k = 0; k < t->own_udp_hashed_pool_count; ++k)
                        json_object_array_add(hp, json_object_new_int((int32_t)t->own_udp_hashed_pools[k]));
                    json_object_object_add(j, "udpHashedPools", hp);
                }
            }
        }
        if (has_own_pba) {
            t->udp_own_pba_lo = pba_lo;
            t->udp_own_pba_hi = pba_hi;
            op_ju(j, "udpPbaLo", pba_lo);
            op_ju(j, "udpPbaHi", pba_hi);
            uint16_t pts[3 + UDP_MAPPING_SAMPLES + UDP_AUX_PROBES];
            size_t pn = 0;
            append_sample_port(pts, &pn, sizeof(pts) / sizeof(pts[0]), t->udp_own_pba_tip1);
            append_sample_port(pts, &pn, sizeof(pts) / sizeof(pts[0]), t->udp_own_pba_tip2);
            append_sample_port(pts, &pn, sizeof(pts) / sizeof(pts[0]), t->mapped_port);
            for (int i = 0; i < UDP_MAPPING_SAMPLES; ++i)
                append_sample_port(pts, &pn, sizeof(pts) / sizeof(pts[0]), t->probes[index].udp_ports[i]);
            for (int k = 0; k < UDP_AUX_PROBES; ++k)
                append_sample_port(pts, &pn, sizeof(pts) / sizeof(pts[0]), t->probes[index].udp_aux_ports[k]);
            compute_pba_tips(pts, pn, pba_lo, pba_hi, &t->udp_own_pba_tip1, &t->udp_own_pba_tip2);
            if (own_compact_pba && t->udp_own_pba_tip1 && !t->udp_own_pba_tip2) {
                uint16_t mid = (uint16_t)((uint32_t)pba_lo + ((uint32_t)pba_hi - (uint32_t)pba_lo + 1u) / 2u);
                int need_hi = t->udp_own_pba_tip1 < mid;
                uint16_t best_other = 0;
                for (unsigned i = 0; i < c->udp_pool_witness_count && i < FP_TCP_PROBE_MAX; ++i) {
                    uint16_t wp = op_addr_port(&c->udp_pool_witness_mapped[i]);
                    if (wp < pba_lo || wp > pba_hi)
                        continue;
                    if (need_hi ? (wp >= mid) : (wp < mid)) {
                        if (wp > best_other)
                            best_other = wp;
                    }
                }
                if (best_other) {
                    if (need_hi) {
                        t->udp_own_pba_tip2 = best_other;
                    } else {
                        t->udp_own_pba_tip2 = t->udp_own_pba_tip1;
                        t->udp_own_pba_tip1 = best_other;
                    }
                }
            }
            if (t->udp_own_pba_tip1 >= pba_lo && t->udp_own_pba_tip1 <= pba_hi)
                op_ju(j, "udpPbaTip1", t->udp_own_pba_tip1);
            if (t->udp_own_pba_tip2 >= pba_lo && t->udp_own_pba_tip2 <= pba_hi)
                op_ju(j, "udpPbaTip2", t->udp_own_pba_tip2);
        } else if (t->udp_pool_blade_count == 0 && !c->udp_split_eim && !t->own_udp_split_eim) {
            uint16_t umlo[4] = {0}, umhi[4] = {0};
            unsigned umcnt = detect_udp_multi_pba_blocks(c, t, umlo, umhi);
            if (umcnt >= 2u && umcnt <= 4u) {
                json_object *uarr = json_object_new_array();
                if (uarr) {
                    for (unsigned i = 0; i < umcnt; ++i) {
                        json_object_array_add(uarr, json_object_new_int((int32_t)umlo[i]));
                        json_object_array_add(uarr, json_object_new_int((int32_t)umhi[i]));
                    }
                    json_object_object_add(j, "udpMultiPba", uarr);
                }
            }
        }
        if (t->udp_pool_blade_count == 0 && !c->udp_split_eim && !t->own_udp_split_eim &&
            t->mapped_ip[0] && !has_own_pba) {
            uint8_t umod_step = 0, umod_rem = 0;
            if (detect_ip_mod_step(c, t, t->mapped_ip, 9u, &umod_step, &umod_rem)) {
                op_ju(j, "udpModStep", umod_step);
                op_ju(j, "udpModRem", umod_rem);
            }
        }
    }
    publish_sample_age(t->udp_sample_at ? t->udp_sample_at : t->probes[index].last_rx, j);
    return kind;
}
/* Only peers that exchanged compatible IPv4 windows use the ordered punch.
 * The less predictable side receives. With two predictable sides, the node
 * answering the control-plane request receives. Both derive the same roles. */
static int ordered_udp_role(const fastp2p_client *c, const tunnel *t) {
    if (t->lan || t->relay_wait || t->udp_direct_port || strcmp(t->mode, "udppunch") ||
        t->family != OP_FAM_V4 || choose_punch_family(c, t) != OP_FAM_V4)
        return UDP_PUNCH_LEGACY;
    int own_escalated = t->udp_punch_kind ? t->own_udp_escalated : udp_easy_should_escalate(c);
    if (t->udp_dual_punch && !t->udp_pool_blade_count && !t->peer_udp_blade_count &&
        !own_escalated && t->peer_udp_rate < UDP_EASY_SYM_ESCALATE_RATE) {
        /* The cone must open its address/port filter before the symmetric
         * side creates its mapping to the cone's stable public endpoint. */
        if (t->sym_alt_base && t->sym_base == t->remote_ports[OP_FAM_V4] &&
            c->nat[OP_FAM_V4].type == NAT_CONE)
            return UDP_PUNCH_RECEIVE;
        if (t->udp_punch_kind == 2 && t->udp_peer_cone && !t->sym_count &&
            t->own_sym_alt_base != 0)
            return UDP_PUNCH_SEND;
    }
    /* The side that published a window is the one that waits to be found; the other one
     * sprays it. An offer is only usable when it names our own advertised port. */
    int mine = t->udp_punch_kind;
    /* A peer that publishes symBase without udpPunchOrder predates the ordered punch;
     * keep the single-endpoint behaviour for it. */
    int theirs = t->udp_punch_order && t->udp_peer_kind && t->sym_count &&
                 t->sym_base == t->remote_ports[OP_FAM_V4] ? t->udp_peer_kind : 0;
    if (!mine && !theirs)
        return UDP_PUNCH_LEGACY;
    if (!mine)
        return UDP_PUNCH_SEND;   /* only the peer published: spray it */
    if (!theirs)
        return UDP_PUNCH_RECEIVE; /* only we published: they spray ours */
    /* Split-EIM (2..4 static EIM pools per socket) allocates zero additional ports
     * across outbound destinations, so let Split-EIM sweep the peer's window/wall
     * while the peer punches Split-EIM's exact static ports. */
    if (t->own_udp_split_eim != t->peer_udp_split_eim &&
        t->udp_pool_blade_count == 0 && t->peer_udp_blade_count == 0)
        return t->own_udp_split_eim ? UDP_PUNCH_SEND : UDP_PUNCH_RECEIVE;
    /* Both published: the side whose mapping is more predictable does the walking. */
    if (mine != theirs)
        return mine == 1 ? UDP_PUNCH_SEND : UDP_PUNCH_RECEIVE;
    /* Address-Dependent Mapping (ADM) allocates only one port per peer IP across all
     * destination ports, so let ADM spray APDM's multi-socket candidate wall. */
    if (t->udp_own_addr_only != t->peer_udp_addr_only)
        return t->udp_own_addr_only ? UDP_PUNCH_SEND : UDP_PUNCH_RECEIVE;
    /* Equally unpredictable windows where only one side published a blade pool:
     * the blade-pool side receives (opening candidate sockets across its blades)
     * so the peer sends the drift-compensated blade comb against those blades. */
    if ((t->udp_pool_blade_count > 0) != (t->peer_udp_blade_count > 0))
        return t->peer_udp_blade_count > 0 ? UDP_PUNCH_SEND : UDP_PUNCH_RECEIVE;
    {
        int own_split = (!t->own_sym_dual_seq && c->nat[OP_FAM_V4].type == NAT_HARD_SYM) ||
                        (!t->own_sym_dual_seq &&
                         udp_alternate_mapping(&t->probes[OP_FAM_V4]) && !udp_easy_should_escalate(c));
        int peer_split = t->sym_split && !t->sym_dual_seq;
        if (own_split != peer_split)
            return own_split ? UDP_PUNCH_RECEIVE : UDP_PUNCH_SEND;
    }
    {
        int own_pba = t->udp_own_pba_hi > t->udp_own_pba_lo;
        int peer_pba = t->peer_udp_pba_hi > t->peer_udp_pba_lo;
        if (own_pba != peer_pba)
            return peer_pba ? UDP_PUNCH_SEND : UDP_PUNCH_RECEIVE;
    }
    if (t->punch_round >= 1u &&
        (t->punch_role == TCP_PUNCH_OPENER || t->punch_role == TCP_PUNCH_DIALER))
        return t->punch_role == TCP_PUNCH_OPENER ? UDP_PUNCH_RECEIVE : UDP_PUNCH_SEND;
    return t->initiator ? UDP_PUNCH_SEND : UDP_PUNCH_RECEIVE;
}

/* The allocated port is valid on the router's WAN address. An outer NAT
 * can expose a different address and may not forward that port. */
static uint16_t public_mapping_port(const char *observed_ip, uint16_t port, uint32_t wan) {
    op_addr probe;
    if (!port || !wan || op_addr_from_text(&probe, observed_ip, 0) ||
        public_ipv4(&probe) != ntohl(wan))
        return 0;
    return port;
}

static void report_port_mapping(const fastp2p_client *c, json_object *j) {
    const char *ip = c->ip[OP_FAM_V4];
    uint16_t tcp = public_mapping_port(ip, c->mapped_listener.tcp, c->mapped_listener.tcp_wan);
    uint16_t udp = public_mapping_port(ip, c->mapped_listener.udp, c->mapped_listener.udp_wan);
    op_js(j, "mappedIPv4", tcp || udp ? ip : "");
    op_ju(j, "mappedTCPPort", tcp);
    op_ju(j, "mappedUDPPort", udp);
    /* Invariant 3: keep public_mapping_port() untouched; report 100.64.0.0/10 CPE mappings
     * in isolated fields so intra-CGNAT pool peers can try a sidecar dial with zero regression. */
    uint32_t cgn_tcp_h = c->mapped_listener.tcp && c->mapped_listener.tcp_wan
                             ? ntohl(c->mapped_listener.tcp_wan)
                             : 0u;
    uint32_t cgn_udp_h = c->mapped_listener.udp && c->mapped_listener.udp_wan
                             ? ntohl(c->mapped_listener.udp_wan)
                             : 0u;
    int have_cgn_tcp = cgn_tcp_h && ipv4_is_cgnat_host(cgn_tcp_h);
    int have_cgn_udp = cgn_udp_h && ipv4_is_cgnat_host(cgn_udp_h);
    if (have_cgn_tcp || have_cgn_udp) {
        uint32_t wan_h = have_cgn_tcp ? cgn_tcp_h : cgn_udp_h;
        char cgn_text[OP_ADDR_TEXT] = "";
        ipv4_to_text(wan_h, cgn_text);
        if (cgn_text[0]) {
            op_js(j, "cgnWanIP", cgn_text);
            op_ju(j, "cgnWanTCPPort", have_cgn_tcp ? c->mapped_listener.tcp : 0u);
            op_ju(j, "cgnWanUDPPort",
                  (have_cgn_udp && (!have_cgn_tcp || cgn_udp_h == cgn_tcp_h))
                      ? c->mapped_listener.udp
                      : 0u);
        }
    }
}

/* Advertise the shared listener only when the IPv6 probe retained its
 * interface address and port. A translated IPv6 mapping would not establish
 * whether the listener is reachable at the same port. */
static uint16_t ipv6_udp_listener_port(const fastp2p_client *c, const tunnel *t) {
    op_addr mapped, local;
    if (c->udp_listener[OP_FAM_V6] < 0 || !t->mapped_ports[OP_FAM_V6] ||
        t->mapped_ports[OP_FAM_V6] != t->probes[OP_FAM_V6].local_port ||
        op_addr_from_text(&mapped, t->mapped_text[OP_FAM_V6], 0) ||
        op_addr_family(&mapped) != AF_INET6 ||
        op_addr_from_text(&local, c->local_ip[OP_FAM_V6], 0) ||
        !op_addr_routable(&mapped) || !op_addr_equal(&mapped, &local))
        return 0;
    return c->public_port;
}

static void probe_complete(fastp2p_client *c, int index) {
    tunnel *t = &c->tunnels[index];
    /* Listen on the port this client is about to advertise. The TCP punch used to
     * create the listener lazily, only after a dial failed, so for a short window
     * the published endpoint - exactly what a LAN peer dials - had nothing behind
     * it, and the two ends ended up chasing different ports. */
    if (!strcmp(t->mode, "tcppunch") && tcp_punch_listen(c, index))
        return;
    json_object *j = json_object_new_object();
    op_js(j, "from", c->node);
    /* On a LAN punch the peers exchange private addresses and local ports; the
     * gateway-observed address is only meaningful when a NAT is in between.
     * fromIP/coneNatPort stay strictly the IPv4 observation (SPEC): an old
     * peer reads only these two and must see exactly what the old build
     * published. fromIP6/coneNatPort6 are new fields an old peer ignores, and
     * they are only sent when this client actually measured an IPv6 mapping. */
    char adv_lan_v4[OP_ADDR_TEXT] = "";
    if (t->lan) {
        if (t->lan_local_ip[0]) {
            address_copy(adv_lan_v4, t->lan_local_ip);
        } else if (t->peer_ready[OP_FAM_V4] && t->peer_text[OP_FAM_V4][0]) {
            lan_select_local_ipv4(c, t->peer_text[OP_FAM_V4], adv_lan_v4, NULL);
        } else {
            const char *hint_peer_lan = NULL;
            for (int i = 0; i < NA; ++i)
                if (c->apps[i].used && !strcmp(c->apps[i].peer, t->peer) &&
                    c->apps[i].peer_lan[0]) {
                    hint_peer_lan = c->apps[i].peer_lan;
                    break;
                }
            lan_select_local_ipv4(c, hint_peer_lan, adv_lan_v4, NULL);
        }
        if (!adv_lan_v4[0]) {
            char tmp[OP_ADDR_TEXT] = "";
            address_copy(adv_lan_v4, primary_lan_ipv4(c, tmp));
        }
        address_copy(t->lan_local_ip, adv_lan_v4);
    }
    op_js(j, "fromIP", t->lan ? adv_lan_v4
                              : t->mapped_text[OP_FAM_V4][0] ? t->mapped_text[OP_FAM_V4]
                                                             : c->ip[OP_FAM_V4]);
    op_js(j, "version", WIRE_VERSION);
    op_ju(j, "natType", local_transport_nat(c, t->transport));
    op_ju(j, "udpNatType", (uint64_t)c->nat[OP_FAM_V4].type);
    op_ju(j, "tcpNatType", c->tcp_nat.family[OP_FAM_V4].type);
    if (t->tcp_v2) op_ju(j, "tcpPunchV2", 1);
    if (t->tcp_punch_immediate) op_ju(j, "tcpPunchImmediate", 1);
    publish_tcp_mapping(c, t, j);
    publish_tcp_pool(c, t, j);
    /* Each family publishes independently: only the pair that was actually
     * measured is written, so a v6 LAN port can never ride in the v4 fields an
     * old peer reads (SPEC). */
    /* A host whose mapping is its own address has no translation, so the business
     * port *is* the public port. Publishing 0 there - which is what happens when
     * the gateway mapping probe is unreachable - leaves the peer with no port to
     * dial, so it punches blindly and ends up on the relay. */
    int no_translation = nat_filter_level(&c->udp_filter, mono()) >= 6;
    /* An unmeasured mapping still has to name a port: with 0 the peer learns
     * nothing for this family and the round starts with no dialable endpoint at all.
     * The listening port is the best available guess - it is the right answer on a
     * port-preserving mapping, and on a translating one it is still a port the peer
     * can spray around. */
    op_ju(j, "coneNatPort", t->mapped_ports[OP_FAM_V4]
                              ? t->mapped_ports[OP_FAM_V4]
                              : (no_translation ? c->public_port : t->local_port));
    if (!t->mapped_ports[OP_FAM_V4] && !no_translation)
        emit(c, FASTP2P_EVENT_TUNNEL, t->id, 0,
             "TCP punch mapping not measured; advertising the listening port instead");
    if (t->mapped_ports[OP_FAM_V6]) {
        op_js(j, "fromIP6",
              t->lan ? c->local_ip[OP_FAM_V6] : t->mapped_text[OP_FAM_V6]);
        op_ju(j, "coneNatPort6", t->mapped_ports[OP_FAM_V6]);
    }
    /* A LAN punch must hand the peer the port this client actually listens on:
     * coneNatPort is the NAT mapping, which is a different port and is not open on
     * the private address. New fields only, so a peer that does not understand
     * them keeps using the public pair it already knows. */
    if (t->lan) {
        op_ju(j, "lan", 1);
        op_js(j, "fromIPLan", adv_lan_v4);
        op_ju(j, "lanPort", t->local_port);
        op_ipv4_if ifs[OP_LOCAL_IPV4_MAX];
        unsigned nif = lan_collect_local_ipv4s(c, ifs, OP_LOCAL_IPV4_MAX);
        json_object *lan_list = json_object_new_array();
        if (lan_list) {
            op_addr adv_chk;
            if (adv_lan_v4[0] && !op_addr_from_text(&adv_chk, adv_lan_v4, 0) &&
                op_addr_private(&adv_chk))
                json_object_array_add(lan_list, json_object_new_string(adv_lan_v4));
            for (unsigned i = 0; i < nif; ++i) {
                char text[OP_ADDR_TEXT];
                ipv4_to_text(ifs[i].addr, text);
                if (adv_lan_v4[0] && !strcmp(text, adv_lan_v4))
                    continue;
                json_object_array_add(lan_list, json_object_new_string(text));
            }
            if (json_object_array_length(lan_list) > 0)
                json_object_object_add(j, "fromIPLanList", lan_list);
            else
                json_object_put(lan_list);
        }
        char note[160];
        snprintf(note, sizeof(note), "LAN punch advertising %s:%u (interfaces %u, mapped port %u)",
                 adv_lan_v4, (unsigned)t->local_port, nif, (unsigned)t->mapped_ports[OP_FAM_V4]);
        emit(c, FASTP2P_EVENT_TUNNEL, t->id, 0, note);
    }
    op_ju(j, "id", t->id);
    t->udp_punch_kind = announce_sym_window(c, t, j, t->family);
    if (t->initiator) {
        op_js(j, "linkMode", t->mode);
        /* Peers that understand the shared listener advertise its port in
         * their reply. Other peers proceed with the existing punch. */
        if (t->tcp_punch_immediate && c->public_port)
            op_ju(j, "tcpDirect", 1);
        if (t->transport == FASTP2P_TRANSPORT_QUIC && !t->skip_udp_direct &&
            !t->relay_wait && has_udp_listener(c)) {
            op_ju(j, "udpDirect", 1);
            if (!t->lan && !strcmp(t->mode, "udppunch")) {
                t->udp_reverse_port = public_mapping_port(t->mapped_text[OP_FAM_V4],
                                                          c->mapped_listener.udp, c->mapped_listener.udp_wan);
                t->udp_reverse_port6 = ipv6_udp_listener_port(c, t);
            }
            if (t->udp_reverse_port)
                op_ju(j, "udpReversePort", t->udp_reverse_port);
            if (t->udp_reverse_port6) {
                op_ju(j, "udpReversePort6", t->udp_reverse_port6);
                if (t->udp_reverse6_retry)
                    op_ju(j, "udpReverse6", 1);
            }
        }
        op_ju(j, "isServer", 1);
        op_ju(j, "lan", t->lan ? 1 : 0);
        op_js(j, "underlayProtocol", t->transport == FASTP2P_TRANSPORT_QUIC ? "quic" : "tcp");
        t->udp_punch_order = t->udp_punch_kind && t->family == OP_FAM_V4 &&
                             !strcmp(t->mode, "udppunch");
        if (t->udp_punch_order)
            op_ju(j, "udpPunchOrder", 1);
        if (t->transport == FASTP2P_TRANSPORT_QUIC && !t->lan && !t->relay_wait &&
            t->mapped_ports[OP_FAM_V4] && !strcmp(t->mode, "udppunch") &&
            !t->udp_pool_blade_count && !udp_easy_should_escalate(c))
            op_ju(j, "udpPunchDual", 1);
        push(c, t->peer, PUSH_CONNECT, j);
        {
            /* Prove the offer left this host: without it a silent T_REPLY timeout
             * cannot be told apart from a push the gateway never delivered. */
            char sent[180];
            snprintf(sent, sizeof(sent), "connect request sent to %s (mode %s, family %d, tunnel %llu)",
                     t->peer, t->mode, t->family, (unsigned long long)t->id);
            emit(c, FASTP2P_EVENT_TUNNEL, t->id, 0, sent);
        }
        t->state = T_REPLY;
        t->deadline = mono() + 12 * NS;
    } else {
        int fast_udppunch = t->transport == FASTP2P_TRANSPORT_QUIC && !strcmp(t->mode, "udppunch");
        uint64_t lead_ns = fast_udppunch ? (250 * MS) : (3 * NS);
        uint64_t ts = (uint64_t)((int64_t)wall() - c->clock_delta) + lead_ns;
        op_js(j, "to", t->peer);
        op_ju(j, "punchts", ts);
        uint16_t reverse_port = 0;
        int family = choose_punch_family(c, t);
        {
            /* Which family the responder picked and why: a host whose own v6 mapping
             * was never measured must not answer on a v6 endpoint the peer cannot
             * reach, and without these numbers the choice is invisible. */
            char pick[240];
            snprintf(pick, sizeof(pick),
                     "punch family %d (v4 usable=%d mapped=%u/%s, v6 usable=%d mapped=%u/%s, ipv4_only=%d, reverse6=%u)",
                     family, family_usable(c, t, OP_FAM_V4), (unsigned)t->mapped_ports[OP_FAM_V4],
                     t->mapped_text[OP_FAM_V4], family_usable(c, t, OP_FAM_V6),
                     (unsigned)t->mapped_ports[OP_FAM_V6], t->mapped_text[OP_FAM_V6], t->ipv4_only,
                     (unsigned)t->udp_reverse_port6);
            emit(c, FASTP2P_EVENT_TUNNEL, t->id, 0, pick);
        }
        if (!t->lan && family == OP_FAM_V4) {
            const char *ip = t->mapped_text[OP_FAM_V4];
            op_addr peer_v4;
            int local_peer = t->peer_ready[OP_FAM_V4] &&
                                     !op_addr_from_text(&peer_v4, t->peer_text[OP_FAM_V4], 0)
                                 ? peer_is_local(&peer_v4)
                                 : peer_is_local(&t->peer_addr);
            uint16_t mapped_tcp = public_mapping_port(ip, c->mapped_listener.tcp, c->mapped_listener.tcp_wan);
            if (t->tcp_direct_port && mapped_tcp)
                t->tcp_direct_port = mapped_tcp;
            else if (t->tcp_direct_port && local_peer)
                /* A peer on the same host or LAN reaches the listener this client
                 * keeps for it, so that port is the one to publish. Swapping in the
                 * probe mapping here is what stopped the two local test clients from
                 * ever finding each other. */
                t->tcp_direct_port = c->public_port;
            else if (t->tcp_direct_port) {
                /* Unsolicited inbound TCP connections are dropped behind filtered or
                 * symmetric NATs unless mapped via UPnP/NAT-PMP or coming from a local
                 * peer. Skipping the dead direct-connect dial avoids wasting
                 * TCP_DIRECT_WAIT (1 s) and keeps opener spray aligned with the dialer array. */
                int tcp_level = tcp_nat_level(c);
                if (tcp_level == 2 || tcp_level == 3 || tcp_level == 4 || tcp_level == 7)
                    t->tcp_direct_port = 0;
                else if (tcp_level == 6 && c->listener[OP_FAM_V4] >= 0 && c->public_port)
                    t->tcp_direct_port = c->public_port;
                else if (t->mapped_port)
                    /* Without UPnP the only port the peer can reach is the one the
                     * carrier NAT actually allocated: a CGNAT rewrites the source
                     * port, so advertising the local listener port gives the peer a
                     * port that was never open. t->mapped_port is what the gateway's
                     * probe observed for the very socket this punch will use. */
                    t->tcp_direct_port = t->mapped_port;
            }
            uint16_t mapped_udp = public_mapping_port(ip, c->mapped_listener.udp, c->mapped_listener.udp_wan);
            if (t->udp_direct_port && mapped_udp) {
                t->udp_direct_port = mapped_udp;
            } else if (t->udp_reverse_port) {
                reverse_port = t->udp_reverse_port;
            } else if (t->udp_direct_port) {
                /* Unsolicited inbound packets to c->public_port are dropped behind
                 * restricted-cone/symmetric NATs or a symmetric UDP firewall unless
                 * mapped via UPnP/NAT-PMP or coming from a local peer. Skipping the
                 * dead direct-listener dial avoids wasting UDP_DIRECT_WAIT + 2 s on
                 * Attempt 1 before falling back to hole punching. */
                if (!local_peer) {
                    int level = nat_level(c);
                    int explicit_pub_no_nat = c->stun.no_nat && c->requested_public_port &&
                                              c->public_port == c->requested_public_port &&
                                              c->udp_listener[OP_FAM_V4] >= 0;
                    if (!explicit_pub_no_nat &&
                        (c->udp_listener[OP_FAM_V4] < 0 ||
                         level == 0 || level == 2 || level == 3 || level == 4 || level == 7))
                        t->udp_direct_port = 0;
                }
            }
        } else if (!t->lan && family == OP_FAM_V6) {
            if (t->udp_reverse_port6) {
                op_ju(j, "udpReverse6Cap", 1);
                if (t->udp_reverse6_retry || !t->udp_direct_port || c->udp_listener[OP_FAM_V6] < 0)
                    reverse_port = t->udp_reverse_port6;
            } else if (c->udp_listener[OP_FAM_V6] < 0) {
                t->udp_direct_port = 0;
            }
        } else if (!t->lan && family != OP_FAM_V6) {
            t->udp_reverse_port6 = 0;
        }
        if (reverse_port) {
            t->server = 0;
            t->udp_direct_port = reverse_port;
            op_ju(j, family == OP_FAM_V6 ? "udpReverse6" : "udpReverse", 1);
            emit(c, FASTP2P_EVENT_TUNNEL, t->id, 0, family == OP_FAM_V6
                ? "Dialing the initiator's IPv6 UDP listener" : "Dialing the initiator's mapped UDP listener");
        }
        if (t->tcp_direct_port)
            op_ju(j, "tcpDirectPort", t->tcp_direct_port);
        if (t->udp_direct_port && !reverse_port)
            op_ju(j, "udpDirectPort", t->udp_direct_port);
        /* A symmetric responder has to publish its window as well: it used to be the
         * only role that did, then the call moved into the request builder and the
         * responder silently stopped offering one, which left a cone initiator with
         * nothing to spray. */
        t->udp_punch_kind = announce_sym_window(c, t, j, family);
        if (udp_easy_should_escalate(c) || t->peer_udp_rate >= UDP_EASY_SYM_ESCALATE_RATE)
            t->udp_dual_punch = 0;
        if (t->udp_punch_kind)
            op_ju(j, "udpPunchOrder", 1);
        t->udp_punch_role = ordered_udp_role(c, t);
        if (t->udp_punch_role && t->udp_dual_punch &&
            !t->udp_pool_blade_count && !t->peer_udp_blade_count)
            op_ju(j, "udpPunchDual", 1);
        push(c, t->peer, 2, j);
        /* The v2 punch starts immediately: the ladder paces the retries and the
         * initiator may still reach our shared listener in parallel. */
        int fast_lan_xsub = t->lan && t->lan_cross_subnet &&
                            fastp2p_env_enabled("FASTP2P_LAN_FAST_FAIL", 1);
        uint64_t wait_ns = t->lan ? 0 : punch_wait_ns(c, t);
        if (!t->lan && t->punch_delay_set && t->peer_return_ms &&
            wait_ns < (uint64_t)t->peer_return_ms * MS)
            wait_ns = (uint64_t)t->peer_return_ms * MS;
        uint64_t delay = reverse_port ? 100 * MS
                         : t->tcp_v2 ? 0
                         : t->tcp_direct_port ? (t->lan && t->lan_cross_subnet
                                                     ? (fast_lan_xsub ? 180 * MS : 250 * MS)
                                                     : TCP_DIRECT_WAIT)
                         : t->tcp_punch_immediate || t->udp_punch_role || t->lan ? 0
                         : wait_ns ? 0 : lead_ns;
        if (fast_udppunch && !t->udp_punch_role && wait_ns > 350 * MS)
            wait_ns = 350 * MS;
        t->at = mono() + delay + wait_ns;
        t->state = t->udp_direct_port && !reverse_port ? T_UDP_DIRECT : T_TIME;
        t->deadline = t->lan
                          ? (t->at + (t->lan_cross_subnet
                                          ? (fast_lan_xsub ? 350 * MS : 1500 * MS)
                                          : 3 * NS))
                          : (t->udp_direct_port ? mono() + UDP_DIRECT_WAIT + 500 * MS : t->at + 10 * NS);
        if (!strcmp(t->mode, "tcp4") || !strcmp(t->mode, "intranet") || !strcmp(t->mode, "udp4"))
            t->at = mono();
    }
    json_object_put(j);
    if (t->transport == FASTP2P_TRANSPORT_TCP) {
        /* The TCP probe connections are finished: a TCP punch re-binds the
         * source port it observed, so they are closed here, LAN included. */
        probe_socket_close(t);
        if (t->fd >= 0) {
            op_close(t->fd);
            t->fd = -1;
        }
        if (!strcmp(t->mode, "tcppunch") && !t->tcp_v2) {
            int lfam = t->family >= 0 ? t->family : OP_FAM_V4;
            t->listen_fd = socket_bound(0, tunnel_source_text(c, t, lfam), t->local_port, 1);
            if (t->listen_fd < 0 || op_listen(t->listen_fd, 4))
                close_tunnel(c, index, "TCP punch listener failed");
        }
    }
}
static int tcp_punch_listen_try(fastp2p_client *c, int index, int fatal) {
    tunnel *t = &c->tunnels[index];
    if (t->listen_fd >= 0) return 0;
    int lfam = t->family >= 0 ? t->family : OP_FAM_V4;
    t->listen_fd = socket_bound(0, tunnel_source_text(c, t, lfam), t->local_port, 1);
    if (t->listen_fd < 0 || op_listen(t->listen_fd, 4)) {
        if (t->listen_fd >= 0) {
            op_close(t->listen_fd);
            t->listen_fd = -1;
        }
        if (fatal)
            close_tunnel(c, index, "TCP punch fallback listener failed");
        return -1;
    }
    {
        /* The listener owns the LOCAL port whose mapping the peer dials; calling that
         * "the mapped source port" sent one debugging session after the wrong number. */
        char note[160];
        snprintf(note, sizeof(note), "TCP punch listening on local %u (mapped %u)",
                 (unsigned)t->local_port, (unsigned)t->mapped_port);
        emit(c, FASTP2P_EVENT_TUNNEL, t->id, 0, note);
    }
    return 0;
}
static int tcp_punch_listen(fastp2p_client *c, int index) {
    return tcp_punch_listen_try(c, index, 1);
}
/* Interleave the walk so the reported port is tried first and the window grows
 * evenly on both sides: 0, +1, -1, +2, -2, ... */
static uint16_t tcp_scan_port(uint16_t base, int step) {
    int delta = (step + 1) / 2;
    if (step > 0 && (step & 1) == 0)
        delta = -delta;
    int port = (int)base + delta;
    if (port < 1)
        port += 65535;
    if (port > 65535)
        port -= 65535;
    return (uint16_t)port;
}
/* How many ports each side of the reported one the opener sprays. The operator can
 * widen it without a rebuild (FASTP2P_TCP_SPRAY, 16..8192), because how wide a
 * carrier's allocation really spreads cannot be known from here. */
static unsigned tcp_spray_width(void) {
    static unsigned width;
    if (width)
        return width;
    width = TCP_PUNCH_SPRAY;
    const char *text = getenv("FASTP2P_TCP_SPRAY");
    if (text && *text) {
        unsigned long value = strtoul(text, NULL, 10);
        if (value >= 16 && value <= 8192)
            width = (unsigned)value;
    }
    return width;
}
/* The peer's own mapping observation decides how it can be dialled, and the two
 * families of cases need opposite strategies:
 *  - a stable (cone) peer keeps one mapping per source port, so its published port
 *    is the only reachable one. Walking to its neighbours cannot help, and on a
 *    destination-dependent NAT every different destination port also changes the
 *    peer's source mapping, which is exactly what our filter must learn;
 *  - a peer whose mapping changes per destination has to be reached by opening a
 *    window (predicted from its measured step, or sprayed when there is none). */
enum { TCP_PEER_UNKNOWN, TCP_PEER_STABLE, TCP_PEER_MOVES };
static int tcp_peer_kind(const tunnel *t) {
    if (t->peer_tcp_mapping == FP_TCP_MAP_STABLE)
        return TCP_PEER_STABLE;
    if (t->peer_tcp_dependent || t->peer_tcp_mapping == FP_TCP_MAP_INCREMENT ||
        t->peer_tcp_mapping == FP_TCP_MAP_DECREMENT ||
        t->peer_tcp_mapping == FP_TCP_MAP_UNPREDICTABLE)
        return TCP_PEER_MOVES;
    return TCP_PEER_UNKNOWN;
}
/* 1 when the peer said its mapping moves but published no step: the only usable
 * number it gave us is where its allocator was when it measured. */
static int tcp_peer_unpredictable(const tunnel *t) {
    return t->peer_tcp_mapping == FP_TCP_MAP_UNPREDICTABLE;
}
/* Aim the spray at the freshest port the peer published: its own last observation
 * when it sent one, otherwise the port it measured towards the gateway. */
static uint16_t tcp_spray_base(const tunnel *t, int family) {
    if (tcp_peer_unpredictable(t) && t->peer_tcp_last_port)
        return t->peer_tcp_last_port;
    uint16_t advertised = t->remote_ports[family];
    return advertised ? advertised : (uint16_t)op_addr_port(&t->peer_addr);
}
/* How many ports each side of the aim this pass dials. The operator's
 * FASTP2P_TCP_SPRAY always wins; without it an unpredictable peer gets the wide
 * default, because its fresh ports can be thousands of ports past its observation
 * and a 256-port window then lands entirely behind them. */
static unsigned tcp_spray_width_for(const tunnel *t) {
    if (getenv("FASTP2P_TCP_SPRAY"))
        return tcp_spray_width();
    return tcp_peer_unpredictable(t) ? TCP_PUNCH_SPRAY_WIDE : tcp_spray_width();
}
/* Window bounds for one spray pass, relative to the aim. An unpredictable peer
 * allocates its next ports monotonically, so the window is biased forward: a
 * symmetric window spends half of its SYNs on ports the allocator has already
 * passed. Everything else keeps the historical symmetric window, which is what a
 * port-preserving peer needs. */
static void tcp_spray_window(const tunnel *t, int base, int *low, int *high) {
    unsigned width = tcp_spray_width_for(t);
    int ahead = (int)width;
    int behind = tcp_peer_unpredictable(t) ? (int)width / 8 : (int)width;
    *low = base - behind;
    *high = base + ahead;
}
/* Open our own NAT towards the ports a destination-dependent peer may use, then
 * listen: the peer's SYN arrives from its real mapping, which is inside the
 * sprayed range, so the filter admits it and the listener accepts. */
/* Enumeration of a pool spray: address-major, intervals in the order the peer listed
 * them. Pure so the coverage can be tested without opening a socket. */
static unsigned tcp_pool_target_count(const tunnel *t) {
    unsigned spans = 0;
    for (unsigned s = 0; s < t->peer_pool_span_count; ++s)
        spans += (unsigned)(t->peer_pool_hi[s] - t->peer_pool_lo[s] + 1);
    unsigned total = spans * t->peer_pool_addr_count;
    return total > TCP_POOL_TARGET_MAX ? TCP_POOL_TARGET_MAX : total;
}
static int tcp_pool_target(const tunnel *t, unsigned index, op_addr *out) {
    if (!t->peer_pool_addr_count || !t->peer_pool_span_count)
        return -1;
    unsigned spans = 0;
    for (unsigned s = 0; s < t->peer_pool_span_count; ++s)
        spans += (unsigned)(t->peer_pool_hi[s] - t->peer_pool_lo[s] + 1);
    if (!spans)
        return -1;
    unsigned addr = index / spans, within = index % spans;
    if (addr >= t->peer_pool_addr_count)
        return -1;
    for (unsigned s = 0; s < t->peer_pool_span_count; ++s) {
        unsigned width = (unsigned)(t->peer_pool_hi[s] - t->peer_pool_lo[s] + 1);
        if (within < width) {
            *out = t->peer_pool_addrs[addr];
            op_addr_set_port(out, (uint16_t)(t->peer_pool_lo[s] + within));
            return 0;
        }
        within -= width;
    }
    return -1;
}
static int tcp_peer_birthday(const tunnel *t) {
    if (t->lan || !t->peer_addr.len || peer_is_local(&t->peer_addr))
        return 0;
    if (t->peer_blade_count > 0 || t->peer_tcp_step != 0)
        return 0;
    if (t->peer_pool_addr_count > 1)
        return 0;
    return t->peer_tcp_dependent &&
           (t->peer_tcp_mapping == FP_TCP_MAP_NONE ||
            t->peer_tcp_mapping == FP_TCP_MAP_UNPREDICTABLE);
}
static unsigned tcp_birthday_pool_prefix(const tunnel *t, unsigned pass, unsigned budget) {
    if (!t || !budget)
        return 0;
    if (t->peer_pool_addr_count != 1 || t->peer_pool_span_count == 0)
        return 0;
    if (t->peer_pool_dir != 0 && t->peer_pool_span_count <= TCP_POOL_SPAN_MAX) {
        if (t->punch_role == TCP_PUNCH_AUTO && t->peer_tcp_multi_subpool && !t->peer_tcp_addr_only)
            return budget;
        /* Directed active multi-queue / linear pool: keep 3/4 of the budget tracking
         * the active queues on every pass while preserving 1/4 random safety ports. */
        return (budget * 3u) / 4u;
    }
    if (pass != 0)
        return 0;
    unsigned pool_count = tcp_pool_target_count(t);
    if (!pool_count)
        return 0;
    /* Reserve at least 1/4 of the budget for random birthday ports when spraying
     * 1-2 compact active spans (e.g. dual-queue CGNAT), or 1/2 for wider pools. */
    unsigned max_prefix = t->peer_pool_span_count <= 2u ? (budget * 3u) / 4u : budget / 2u;
    if (!max_prefix)
        return 0;
    return pool_count <= max_prefix ? pool_count : max_prefix;
}
static int tcp_birthday_pool_target_client(const fastp2p_client *c, const tunnel *t, unsigned pass,
                                           double elapsed_s, unsigned index, unsigned prefix_count,
                                           op_addr *out, unsigned *shard_out) {
    if (shard_out)
        *shard_out = 0;
    if (!t || !out || !prefix_count || index >= prefix_count ||
        t->peer_pool_addr_count != 1 || t->peer_pool_span_count == 0)
        return -1;
    if (t->peer_pool_dir == 0 || t->peer_pool_span_count > TCP_POOL_SPAN_MAX)
        return tcp_pool_target(t, index, out);
    unsigned spans = t->peer_pool_span_count;
    int has_lo_card = 0, has_hi_card = 0;
    unsigned lo_spans = 0, hi_spans = 0;
    for (unsigned i = 0; i < spans; ++i) {
        if (t->peer_pool_lo[i] < 32768u) {
            has_lo_card = 1;
            ++lo_spans;
        } else {
            has_hi_card = 1;
            ++hi_spans;
        }
    }
    int dual_card = has_lo_card && has_hi_card && spans >= 3u;
    unsigned own_pba_w = (t->tcp_own_pba_hi > t->tcp_own_pba_lo)
                             ? (unsigned)(t->tcp_own_pba_hi - t->tcp_own_pba_lo + 1u)
                             : 0u;
    int own_compact_pba = own_pba_w >= 64u && own_pba_w <= 256u;
    int aff_half = (c && dual_card &&
                    (t->punch_role == TCP_PUNCH_AUTO ||
                     (t->punch_role == TCP_PUNCH_OPENER && own_compact_pba)))
                       ? blade_affinity_port_half(c, t->peer_id, &t->peer_addr, mono())
                       : 0;
    unsigned s = index % spans;
    unsigned slot = index / spans;
    unsigned per_span = (prefix_count + spans - 1u) / spans;
    if (aff_half == 1 || aff_half == 2) {
        unsigned fav_spans = aff_half == 1 ? lo_spans : hi_spans;
        unsigned oth_spans = aff_half == 1 ? hi_spans : lo_spans;
        unsigned fav_budget = (t->punch_role == TCP_PUNCH_OPENER && own_compact_pba)
                                  ? ((prefix_count * 5u) / 6u)
                                  : ((prefix_count * 3u) / 4u);
        if (fav_spans > 0u && oth_spans > 0u && fav_budget >= fav_spans &&
            prefix_count - fav_budget >= oth_spans) {
            int pick_fav = index < fav_budget;
            unsigned sub_idx = pick_fav ? index : (index - fav_budget);
            unsigned grp_n = pick_fav ? fav_spans : oth_spans;
            unsigned grp_k = sub_idx % grp_n;
            slot = sub_idx / grp_n;
            per_span = ((pick_fav ? fav_budget : (prefix_count - fav_budget)) + grp_n - 1u) / grp_n;
            unsigned seen_grp = 0;
            for (unsigned i = 0; i < spans; ++i) {
                int is_lo = t->peer_pool_lo[i] < 32768u;
                if ((aff_half == 1 && is_lo == pick_fav) || (aff_half == 2 && (!is_lo) == pick_fav)) {
                    if (seen_grp == grp_k) {
                        s = i;
                        break;
                    }
                    ++seen_grp;
                }
            }
        }
    }
    int dir = t->peer_pool_dir > 0 ? 1 : -1;
    uint16_t tip = dir > 0
                       ? (t->peer_pool_hi[s] > TCP_DUAL_QUEUE_FWD_PAD
                              ? (uint16_t)(t->peer_pool_hi[s] - TCP_DUAL_QUEUE_FWD_PAD)
                              : t->peer_pool_hi[s])
                       : ((unsigned)t->peer_pool_lo[s] + TCP_DUAL_QUEUE_FWD_PAD <= 65535u
                              ? (uint16_t)(t->peer_pool_lo[s] + TCP_DUAL_QUEUE_FWD_PAD)
                              : t->peer_pool_lo[s]);
    unsigned rate = t->peer_tcp_rate ? t->peer_tcp_rate : 60u;
    if (elapsed_s < 0.0)
        elapsed_s = 0.0;
    else if (elapsed_s > 35.0)
        elapsed_s = 35.0;
    int32_t bg_drift = (int32_t)((double)rate * elapsed_s + 0.5);
    int32_t self_prior;
    int32_t opener_in_rot = 0;
    unsigned slot_stride = 1u;
    unsigned card_queues = dual_card ? (tip < 32768u ? lo_spans : hi_spans) : spans;
    if (!card_queues)
        card_queues = 1u;
    if (t->punch_role == TCP_PUNCH_OPENER) {
        if (own_compact_pba) {
            double punch_el = elapsed_s > t->spray_launch_elapsed_s
                                  ? (elapsed_s - t->spray_launch_elapsed_s)
                                  : 0.0;
            unsigned rot = pass > 0
                               ? (unsigned)((punch_el + 0.25) / ((double)TCP_ARRAY_HOLD_MS / 1000.0))
                               : 0u;
            if (rot < pass * 2u)
                rot = pass * 2u;
            unsigned dialer_per_q = TCP_PUNCH_ARRAY_LIMIT / card_queues;
            self_prior = (int32_t)(rot * dialer_per_q);
            slot_stride = 1u;
            opener_in_rot = (int32_t)(dialer_per_q / 3u);
        } else {
            unsigned rot = pass > 0 ? (unsigned)(elapsed_s / ((double)TCP_ARRAY_HOLD_MS / 1000.0) + 0.25) : 0u;
            if (rot < pass)
                rot = pass;
            self_prior = (int32_t)(rot * (480u / card_queues));
            if (per_span > 0u && per_span < 96u) {
                slot_stride = (256u / card_queues) / per_span;
                if (slot_stride < 1u)
                    slot_stride = 1u;
                else if (slot_stride > 8u)
                    slot_stride = 8u;
            }
        }
    } else if (t->peer_tcp_multi_subpool && !t->peer_tcp_addr_only) {
        unsigned peer_pass_q = TCP_PINNED_SPRAY_MAX / card_queues;
        self_prior = (int32_t)(pass * peer_pass_q);
        unsigned win_w = peer_pass_q + 128u;
        if (per_span > win_w) {
            if (shard_out)
                *shard_out = slot / win_w;
            slot = slot % win_w;
            per_span = win_w;
        }
    } else {
        self_prior = (int32_t)(pass * (300u / card_queues));
    }
    int32_t back = (t->punch_role == TCP_PUNCH_AUTO && t->peer_tcp_multi_subpool)
                       ? 64
                   : (t->punch_role == TCP_PUNCH_OPENER && own_compact_pba)
                       ? -opener_in_rot
                       : (int32_t)((per_span * slot_stride) / 6u);
    int32_t delta = dir * (bg_drift + self_prior - back + (int32_t)(slot * slot_stride));
    uint16_t port;
    if (dual_card)
        port = half_card_wrap_add(tip, delta);
    else if (dir > 0 && tip >= 1024u && tip < 32768u && (int32_t)tip + delta >= 32768)
        port = (slot & 1u) ? tcp_port_wrap_add(tip, delta) : udp_port_half_wrap_add(tip, delta);
    else
        port = tcp_port_wrap_add(tip, delta);
    *out = t->peer_pool_addrs[0];
    op_addr_set_port(out, port);
    return 0;
}
static inline int tcp_birthday_pool_target(const tunnel *t, unsigned pass, double elapsed_s,
                                           unsigned index, unsigned prefix_count, op_addr *out) {
    return tcp_birthday_pool_target_client(NULL, t, pass, elapsed_s, index, prefix_count, out, NULL);
}
static int tcp_pinned_pool_target(const tunnel *t, unsigned t_idx, op_addr *out) {
    if (!t || !out || t->peer_pool_addr_count != 1 ||
        t->peer_pool_span_count == 0 || t->peer_pool_span_count > TCP_POOL_SPAN_MAX || t->peer_pool_dir == 0)
        return -1;
    unsigned spans = t->peer_pool_span_count;
    unsigned s = t_idx % spans;
    unsigned slot = t_idx / spans;
    int dir = t->peer_pool_dir > 0 ? 1 : -1;
    uint16_t tip = dir > 0
                       ? (t->peer_pool_hi[s] > TCP_DUAL_QUEUE_FWD_PAD
                              ? (uint16_t)(t->peer_pool_hi[s] - TCP_DUAL_QUEUE_FWD_PAD)
                              : t->peer_pool_hi[s])
                       : ((unsigned)t->peer_pool_lo[s] + TCP_DUAL_QUEUE_FWD_PAD <= 65535u
                              ? (uint16_t)(t->peer_pool_lo[s] + TCP_DUAL_QUEUE_FWD_PAD)
                              : t->peer_pool_lo[s]);
    unsigned rate = t->peer_tcp_rate ? t->peer_tcp_rate : 60u;
    double launch_s = t->spray_launch_elapsed_s;
    if (launch_s < 0.0)
        launch_s = 0.0;
    else if (launch_s > 3.0)
        launch_s = 3.0;
    /* Both roles enter start_underlay at the gateway's shared punchDelayMs instant
     * (~450-700 ms after T_TCP_SAMPLE), so the peer's T=0 port has drifted by
     * rate * launch_s on both roles. Center the 64-port pinned window on that T=0 port. */
    int32_t center_drift = (int32_t)((double)rate * launch_s + 0.5);
    if (center_drift > 180)
        center_drift = 180;
    int32_t back = 20;
    int32_t delta = dir * (center_drift - back + (int32_t)slot);
    uint16_t port;
    if (dir > 0 && tip >= 1024u && tip < 32768u && (int32_t)tip + delta >= 32768)
        port = (slot & 1u) ? tcp_port_wrap_add(tip, delta) : udp_port_half_wrap_add(tip, delta);
    else
        port = tcp_port_wrap_add(tip, delta);
    *out = t->peer_pool_addrs[0];
    op_addr_set_port(out, port);
    return 0;
}
static int tcp_local_stepped_vs_unpredictable(const tunnel *t) {
    if (t->lan || !t->peer_addr.len || peer_is_local(&t->peer_addr))
        return 0;
    if (t->punch_role != TCP_PUNCH_AUTO)
        return 0;
    return t->tcp_step != 0 && t->peer_tcp_dependent &&
           t->peer_tcp_step == 0 && t->peer_blade_count == 0;
}
static uint16_t tcp_punch_dial_local_port(const tunnel *t) {
    return tcp_local_stepped_vs_unpredictable(t) ? 0 : t->local_port;
}
static unsigned udp_gcd(unsigned a, unsigned b) {
    while (b) {
        unsigned r = a % b;
        a = b;
        b = r;
    }
    return a;
}
static unsigned udp_coprime_step(unsigned preferred, unsigned span) {
    if (span <= 1u)
        return 1u;
    unsigned step = (preferred % span) | 1u;
    if (!step)
        step = 1u;
    while (udp_gcd(step, span) != 1u) {
        step += 2u;
        if (step >= span)
            step = 1u;
    }
    return step;
}
static uint16_t tcp_birthday_port(tunnel *t, unsigned idx) {
    static const uint16_t steps[] = {251, 389, 509, 641, 769, 997, 1223, 1511};
    if (!t->tcp_birthday_step) {
        if (t->punch_seed) {
            uint32_t salt = t->initiator ? 0u : 32256u;
            t->tcp_birthday_seed = (uint16_t)((t->punch_seed + salt) % 64512u);
            t->tcp_birthday_step = t->tcp_comb_step_small
                                       ? 5u
                                       : steps[(t->punch_seed >> 16) % (sizeof(steps) / sizeof(steps[0]))];
        } else {
            uint64_t r = random_id();
            t->tcp_birthday_seed = (uint16_t)(r % 64512u);
            t->tcp_birthday_step = t->tcp_comb_step_small
                                       ? 5u
                                       : steps[(r >> 16) % (sizeof(steps) / sizeof(steps[0]))];
        }
    } else if (t->tcp_comb_step_small && t->tcp_birthday_step != 5u) {
        t->tcp_birthday_step = 5u;
    }
    if (t->peer_tcp_pba_hi > t->peer_tcp_pba_lo) {
        unsigned span = (unsigned)(t->peer_tcp_pba_hi - t->peer_tcp_pba_lo + 1u);
        unsigned focus_cap = span <= 1024u ? span : 1024u;
        if (idx < focus_cap) {
            unsigned step = udp_coprime_step(t->tcp_birthday_step, span);
            uint32_t offset = ((uint32_t)t->tcp_birthday_seed +
                               (uint32_t)t->punch_round * 37u + idx * step) % span;
            return (uint16_t)(t->peer_tcp_pba_lo + offset);
        }
        idx -= focus_cap;
    }
    uint32_t seq = t->punch_seed ? (t->punch_round * 16384u + idx) : idx;
    return (uint16_t)(1024u + (((uint32_t)t->tcp_birthday_seed + seq * (uint32_t)t->tcp_birthday_step) % 64512u));
}
static uint16_t tcp_birthday_port_pass(tunnel *t, unsigned pass, unsigned idx) {
    /* Invariant 4: Hybrid pass budget. Pass 0-1 focuses on verified multi-block PBA / modulo-step
     * when single-block PBA is absent; Pass 2+ unconditionally reverts to full-range coprime spray. */
    if (t && pass < 2u && t->peer_tcp_pba_hi <= t->peer_tcp_pba_lo &&
        fastp2p_env_enabled("FASTP2P_HYBRID_PBA_PASS", 1)) {
        (void)tcp_birthday_port(t, 0u); /* ensure birthday seed & step are initialized */
        if (t->peer_multi_pba_count >= 2u && t->peer_multi_pba_count <= 4u) {
            unsigned total_span = 0u;
            for (unsigned b = 0; b < t->peer_multi_pba_count; ++b)
                total_span += (unsigned)(t->peer_multi_pba_hi[b] - t->peer_multi_pba_lo[b] + 1u);
            if (total_span > 0u) {
                unsigned step = udp_coprime_step(t->tcp_birthday_step, total_span);
                uint32_t off = ((uint32_t)t->tcp_birthday_seed +
                                (uint32_t)t->punch_round * 41u + pass * 131u + idx * step) %
                               total_span;
                for (unsigned b = 0; b < t->peer_multi_pba_count; ++b) {
                    unsigned bspan = (unsigned)(t->peer_multi_pba_hi[b] - t->peer_multi_pba_lo[b] + 1u);
                    if (off < bspan)
                        return (uint16_t)(t->peer_multi_pba_lo[b] + off);
                    off -= bspan;
                }
            }
        } else if (t->peer_mod_step >= 2u && t->peer_mod_step <= 64u) {
            unsigned m = t->peer_mod_step;
            uint32_t first_p = 1024u;
            uint32_t rem0 = first_p % m;
            if (rem0 != t->peer_mod_rem)
                first_p += (t->peer_mod_rem + m - rem0) % m;
            if (first_p <= 65535u) {
                unsigned count = (unsigned)((65535u - first_p) / m) + 1u;
                unsigned step = udp_coprime_step(t->tcp_birthday_step, count);
                uint32_t k = ((uint32_t)t->tcp_birthday_seed +
                              (uint32_t)t->punch_round * 43u + pass * 137u + idx * step) %
                             count;
                return (uint16_t)(first_p + k * m);
            }
        }
    }
    return tcp_birthday_port(t, idx);
}
static void append_anchor_port(uint16_t *out, unsigned *count, unsigned cap, int port,
                               uint16_t pba_lo, uint16_t pba_hi) {
    if (port < 1024 || port > 65535 || *count >= cap)
        return;
    if (pba_hi > pba_lo && (port < (int)pba_lo || port > (int)pba_hi))
        return;
    uint16_t p = (uint16_t)port;
    for (unsigned i = 0; i < *count; ++i)
        if (out[i] == p)
            return;
    out[(*count)++] = p;
}
static unsigned tcp_birthday_build_anchor_prefix(const tunnel *t, uint16_t *out, unsigned cap) {
    if (!t || !out || !cap)
        return 0;
    int fam = t->family >= 0 && t->family < OP_FAM_COUNT ? t->family : OP_FAM_V4;
    uint16_t a1 = t->peer_tcp_last_port >= 1024u ? t->peer_tcp_last_port : 0;
    uint16_t a2 = t->remote_ports[fam] >= 1024u && t->remote_ports[fam] != a1
                      ? t->remote_ports[fam]
                      : 0;
    if (!a1 && !a2)
        return 0;
    uint16_t pba_lo = t->peer_tcp_pba_lo, pba_hi = t->peer_tcp_pba_hi;
    unsigned count = 0;
    if (a1 && a2 && abs((int)a1 - (int)a2) > 64) {
        for (unsigned d = 1; d <= cap && count < cap; ++d) {
            append_anchor_port(out, &count, cap, (int)a1 + (int)d,
                               (pba_hi > pba_lo && a1 >= pba_lo && a1 <= pba_hi) ? pba_lo : 0,
                               (pba_hi > pba_lo && a1 >= pba_lo && a1 <= pba_hi) ? pba_hi : 0);
            append_anchor_port(out, &count, cap, (int)a2 + (int)d,
                               (pba_hi > pba_lo && a2 >= pba_lo && a2 <= pba_hi) ? pba_lo : 0,
                               (pba_hi > pba_lo && a2 >= pba_lo && a2 <= pba_hi) ? pba_hi : 0);
        }
    } else {
        uint16_t base = a1 ? a1 : a2;
        uint16_t blo = (pba_hi > pba_lo && base >= pba_lo && base <= pba_hi) ? pba_lo : 0;
        uint16_t bhi = blo ? pba_hi : 0;
        for (unsigned d = 1; d <= cap && count < cap; ++d)
            append_anchor_port(out, &count, cap, (int)base + (int)d, blo, bhi);
    }
    return count;
}
static void tcp_spray_close(fastp2p_client *c, tunnel *t) {
    if (t->spray) {
        for (unsigned i = 0; i < t->spray_count; ++i)
            if (t->spray[i].fd >= 0)
                op_close(t->spray[i].fd);
        free(t->spray);
        t->spray = NULL;
    }
    if (t->spray_slots) {
        c->tcp_array_used = c->tcp_array_used > t->spray_slots ? c->tcp_array_used - t->spray_slots : 0;
        t->spray_slots = 0;
    }
    t->spray_count = 0;
    t->spray_cap = 0;
    t->spray_until = 0;
    t->spray_plan_total = 0;
    t->spray_plan_cursor = 0;
    t->spray_plan_per_blade = 0;
    t->spray_plan_pass = 0;
    t->spray_plan_elapsed_s = 0.0;
    t->spray_plan_pool_elapsed_s = 0.0;
    t->spray_plan_birthday = 0;
    t->spray_plan_anchor_prefix = 0;
    t->spray_plan_pinned_prefix = 0;
    t->spray_plan_pinned_targets = 0;
    t->spray_plan_pinned_shards = 0;
    t->spray_plan_pool_prefix = 0;
    t->spray_affinity_blade = -1;
    t->spray_affinity_slots = 0;
    t->spray_next_subburst_ns = 0;
    memset(t->spray_local_ports, 0, sizeof(t->spray_local_ports));
}
static unsigned tcp_own_pba_span(const fastp2p_client *c, const tunnel *t) {
    if (!c || !t || t->lan ||
        c->tcp_nat.family[OP_FAM_V4].type == FP_NAT_STABLE ||
        c->tcp_nat.family[OP_FAM_V4].addr_only_dep)
        return 0;
    uint16_t own_lo = t->tcp_own_pba_lo, own_hi = t->tcp_own_pba_hi;
    if (own_hi <= own_lo && !detect_tcp_pba_block(c, t, &own_lo, &own_hi))
        return 0;
    unsigned span = own_hi > own_lo ? (unsigned)(own_hi - own_lo + 1u) : 0u;
    return span >= 64u && span <= 512u ? span : 0u;
}
static int tcp_hashed_vs_multiseq_mode(const fastp2p_client *c, const tunnel *t) {
    if (!c || !t || t->lan || t->punch_role != TCP_PUNCH_AUTO || !tcp_peer_birthday(t))
        return 0;
    if (!t->peer_tcp_multi_subpool || t->peer_tcp_addr_only ||
        t->peer_pool_addr_count != 1 || t->peer_pool_dir == 0 ||
        t->peer_pool_span_count < 2u || t->peer_pool_span_count > TCP_POOL_SPAN_MAX)
        return 0;
    return !tcp_own_pba_span(c, t) &&
           tcp_catalog_per_dest_hashed(&c->tcp_nat.family[OP_FAM_V4]);
}
static int tcp_multiseq_vs_hashed_mode(const fastp2p_client *c, const tunnel *t) {
    if (!c || !t || t->lan || t->punch_role != TCP_PUNCH_AUTO || !tcp_peer_birthday(t))
        return 0;
    if (tcp_own_pba_span(c, t) || c->tcp_nat.family[OP_FAM_V4].addr_only_dep)
        return 0;
    return t->own_tcp_multi_subpool && t->peer_tcp_dest_hashed;
}
static int tcp_pinned_pool_mode(const fastp2p_client *c, const tunnel *t) {
    if (!c || !t || t->lan || t->punch_role != TCP_PUNCH_AUTO || !tcp_peer_birthday(t))
        return 0;
    if (tcp_hashed_vs_multiseq_mode(c, t))
        return 0;
    if (t->peer_pool_addr_count != 1 || t->peer_pool_dir == 0 ||
        t->peer_pool_span_count < 1u || t->peer_pool_span_count > TCP_POOL_SPAN_MAX)
        return 0;
    return !tcp_own_pba_span(c, t) && !c->tcp_nat.family[OP_FAM_V4].addr_only_dep;
}
static int tcp_peer_hashed_birthday_mode(const fastp2p_client *c, const tunnel *t) {
    if (!c || !t || t->lan || t->punch_role != TCP_PUNCH_AUTO || !tcp_peer_birthday(t))
        return 0;
    if (tcp_own_pba_span(c, t))
        return 0;
    return (t->peer_tcp_mapping == FP_TCP_MAP_UNPREDICTABLE &&
            t->peer_pool_span_count == 0 && t->peer_pool_addr_count == 0 &&
            (t->peer_tcp_pba_hi <= t->peer_tcp_pba_lo ||
             (unsigned)(t->peer_tcp_pba_hi - t->peer_tcp_pba_lo + 1u) > 512u)) ||
           t->peer_tcp_dest_hashed;
}
static unsigned tcp_client_array_limit_for(const fastp2p_client *c, const tunnel *t) {
    return tcp_hashed_vs_multiseq_mode(c, t) ? TCP_HASHED_MULTISEQ_CLIENT_LIMIT
                                             : TCP_ARRAY_CLIENT_LIMIT;
}
static unsigned tcp_tunnel_spray_cap(const fastp2p_client *c, const tunnel *t) {
    unsigned max_cap = tcp_hashed_vs_multiseq_mode(c, t)
                           ? TCP_HASHED_MULTISEQ_SPRAY_MAX
                           : (tcp_pinned_pool_mode(c, t) || tcp_peer_hashed_birthday_mode(c, t))
                                 ? TCP_PINNED_SPRAY_MAX
                                 : TCP_SPRAY_HOLD_MAX;
    unsigned cap = tcp_spray_budget_cap_max(max_cap);
    unsigned own_span = tcp_own_pba_span(c, t);
    if (own_span > 0u) {
        /* Closing a TCP SYN_SENT socket sends no packet on the wire, so each
         * distinct 5-tuple holds one subscriber PBA port until the carrier CGNAT's
         * SYN timeout (~10s) expires. Keep each 3.6s pass <= 5/16 of the PBA block
         * (e.g. 40 sockets for a 128-port PBA) so 3 passes in 10.8s never exhaust
         * the subscriber's port quota. */
        unsigned pba_cap = (own_span * 5u) / 16u;
        if (pba_cap < 32u)
            pba_cap = 32u;
        if (pba_cap < cap)
            cap = pba_cap;
    }
    return cap;
}
static unsigned tcp_tunnel_spray_hold_ms(const fastp2p_client *c, const tunnel *t) {
    if (tcp_own_pba_span(c, t))
        return TCP_COMPACT_PBA_HOLD_MS;
    if (tcp_hashed_vs_multiseq_mode(c, t) || tcp_multiseq_vs_hashed_mode(c, t))
        return TCP_FAST_SYM_HOLD_MS;
    if (tcp_pinned_pool_mode(c, t))
        return TCP_PINNED_HOLD_MS;
    return TCP_SPRAY_HOLD_MS;
}
/* Keep a spray socket in SYN_SENT when the budget allows, otherwise close it: the SYN
 * has left either way, but only a kept socket can complete a simultaneous open. */
static void tcp_spray_keep(fastp2p_client *c, tunnel *t, op_socket fd, uint64_t now) {
    unsigned cap = tcp_tunnel_spray_cap(c, t);
    unsigned client_lim = tcp_client_array_limit_for(c, t);
    if (!t->spray && cap && c->tcp_array_used < client_lim) {
        t->spray = calloc(cap, sizeof(*t->spray));
        if (t->spray)
            t->spray_cap = cap;
    }
    if (!t->spray || t->spray_count >= t->spray_cap ||
        c->tcp_array_used >= client_lim) {
        op_close(fd);
        return;
    }
    t->spray[t->spray_count].fd = fd;
    t->spray[t->spray_count].born_ns = now;
    ++t->spray_count;
    ++t->spray_slots;
    ++c->tcp_array_used;
    if (t->pool_blade_count == 0)
        ++c->tcp_prev_self_syns;
}
static int tcp_dual_pba_grid(const fastp2p_client *c, const tunnel *t) {
    if (!t || t->punch_role != TCP_PUNCH_AUTO || !t->spray_plan_birthday || t->family != OP_FAM_V4)
        return 0;
    if (c->tcp_nat.family[OP_FAM_V4].addr_only_dep || t->peer_tcp_addr_only)
        return 0;
    uint16_t own_lo = t->tcp_own_pba_lo, own_hi = t->tcp_own_pba_hi;
    if (own_hi <= own_lo)
        (void)detect_tcp_pba_block(c, t, &own_lo, &own_hi);
    unsigned own_span = own_hi > own_lo ? (unsigned)(own_hi - own_lo + 1u) : 0u;
    unsigned peer_span = t->peer_tcp_pba_hi > t->peer_tcp_pba_lo
                             ? (unsigned)(t->peer_tcp_pba_hi - t->peer_tcp_pba_lo + 1u)
                             : 0u;
    return own_span >= 64u && own_span <= 1024u && peer_span >= 64u && peer_span <= 1024u;
}
static void blade_affinity_split(unsigned total_budget, unsigned blade_count,
                                 unsigned *aff_slots_out, unsigned *per_other_out) {
    if (blade_count < 2u || total_budget < blade_count) {
        *aff_slots_out = 0;
        *per_other_out = blade_count ? (total_budget / blade_count ? total_budget / blade_count : 1u) : 0;
        return;
    }
    unsigned rem_blades = blade_count - 1u;
    unsigned aff_slots = (total_budget * 68u + 50u) / 100u;
    if (aff_slots < 1u)
        aff_slots = 1u;
    if (aff_slots > total_budget - rem_blades)
        aff_slots = total_budget - rem_blades;
    unsigned per_other = (total_budget - aff_slots) / rem_blades;
    if (per_other < 1u)
        per_other = 1u;
    *aff_slots_out = aff_slots;
    *per_other_out = per_other;
}

static void tcp_spray_blade_target(const tunnel *t, unsigned idx, op_addr *out) {
    unsigned b = 0, s = 0;
    uint32_t stride = TCP_BLADE_STRIDE;
    if (t->spray_affinity_blade >= 0 && (unsigned)t->spray_affinity_blade < t->peer_blade_count &&
        t->peer_blade_count >= 2u && t->spray_affinity_slots > 0u) {
        if (idx < t->spray_affinity_slots) {
            b = (unsigned)t->spray_affinity_blade;
            s = idx;
            stride = TCP_BLADE_AFFINITY_STRIDE;
        } else {
            unsigned rem_idx = idx - t->spray_affinity_slots;
            unsigned rem_blades = t->peer_blade_count - 1u;
            unsigned r = rem_idx % rem_blades;
            b = r >= (unsigned)t->spray_affinity_blade ? r + 1u : r;
            s = rem_idx / rem_blades;
            stride = TCP_BLADE_STRIDE;
        }
    } else {
        b = idx % t->peer_blade_count;
        s = idx / t->peer_blade_count;
    }
    int sym_both = (t->punch_role == TCP_PUNCH_AUTO) &&
                   (t->peer_tcp_dependent || t->peer_tcp_mapping == FP_TCP_MAP_UNPREDICTABLE);
    uint16_t port;
    if (sym_both) {
        const tcp_blade *blade = &t->peer_blades[b];
        uint32_t sym_stride = (t->spray_affinity_blade >= 0 && (int)b == t->spray_affinity_blade)
                                  ? 1u
                                  : TCP_SYM_BLADE_STRIDE;
        int32_t bg = blade->rate > 0
                         ? (int32_t)((double)blade->rate * t->spray_plan_elapsed_s + 0.5)
                         : (int32_t)(t->spray_plan_elapsed_s * 18.0 + 0.5);
        unsigned per_b = t->spray_plan_per_blade ? t->spray_plan_per_blade : 64u;
        int32_t self_adv = (int32_t)(t->spray_plan_pass * (per_b > 96u ? 96u : per_b));
        int32_t parity = (int32_t)(t->spray_plan_pass & 1u);
        port = tcp_port_wrap_add(blade->port, bg + self_adv - 8 + parity + (int32_t)(s * sym_stride));
    } else {
        port = tcp_blade_comb_port_strided(&t->peer_blades[b], t->spray_plan_elapsed_s,
                                           t->spray_plan_pass, s, stride);
    }
    *out = t->peer_blades[b].addr;
    op_addr_set_port(out, port);
}

static int tcp_punch_open_ttl(void);
static int tcp_punch_open_ttl_safe(const fastp2p_client *c, const tunnel *t, unsigned pkt_idx);

static void tcp_spray_inject_batch(fastp2p_client *c, tunnel *t, uint64_t now) {
    if (!t->state || t->state == T_HANDSHAKE || t->state == T_ACTIVE ||
        (!t->peer_blade_count && !t->spray_plan_birthday) ||
        t->spray_plan_cursor >= t->spray_plan_total)
        return;
    int micro_pace = fastp2p_env_enabled("FASTP2P_MICRO_BURST_PACE", 1);
    if (micro_pace && t->spray_next_subburst_ns && now < t->spray_next_subburst_ns)
        return;
    int family = t->family >= 0 ? t->family : OP_FAM_V4;
    unsigned cap = t->spray_cap ? t->spray_cap : tcp_tunnel_spray_cap(c, t);
    int pba_shards = tcp_dual_pba_grid(c, t) ? 24 : 0;
    unsigned client_lim = tcp_client_array_limit_for(c, t);
    unsigned burst_lim = tcp_hashed_vs_multiseq_mode(c, t) ? TCP_HASHED_MULTISEQ_BURST_TICK
                                                           : TCP_SPRAY_BURST_TICK;
    if (micro_pace && burst_lim > 64u)
        burst_lim = 64u;
    unsigned injected = 0;
    while (injected < burst_lim && t->state && t->state != T_HANDSHAKE && t->state != T_ACTIVE &&
           t->spray_plan_cursor < t->spray_plan_total &&
           t->spray_count < cap && c->tcp_array_used < client_lim) {
        unsigned idx = t->spray_plan_cursor++;
        op_addr target;
        int pinned_shard_mode = 0;
        unsigned pinned_shard = 0;
        if (t->spray_plan_birthday) {
            unsigned anchor_end = t->spray_plan_anchor_prefix;
            unsigned pinned_end = anchor_end + t->spray_plan_pinned_prefix;
            unsigned pool_end = pinned_end + t->spray_plan_pool_prefix;
            if (idx < anchor_end) {
                target = t->peer_pool_addr_count == 1 ? t->peer_pool_addrs[0] : t->peer_addr;
                op_addr_set_port(&target, t->spray_anchor_ports[idx]);
            } else if (idx < pinned_end && t->spray_plan_pinned_targets > 0u) {
                unsigned rel = idx - anchor_end;
                pinned_shard = rel / t->spray_plan_pinned_targets;
                unsigned t_idx = rel % t->spray_plan_pinned_targets;
                if (tcp_pinned_pool_target(t, t_idx, &target))
                    continue;
                pinned_shard_mode = 1;
            } else if (idx < pool_end) {
                unsigned pool_shard = 0;
                if (tcp_birthday_pool_target_client(c, t, t->spray_plan_pass,
                                                    t->spray_plan_pool_elapsed_s,
                                                    idx - pinned_end,
                                                    t->spray_plan_pool_prefix, &target,
                                                    &pool_shard))
                    continue;
                if (pool_shard > 0u) {
                    pinned_shard = pool_shard;
                    pinned_shard_mode = 1;
                }
            } else {
                target = t->peer_pool_addr_count == 1 ? t->peer_pool_addrs[0] : t->peer_addr;
                op_addr_set_port(&target, tcp_birthday_port_pass(t, t->spray_plan_pass,
                                                                 t->tcp_birthday_cursor++));
            }
        } else {
            tcp_spray_blade_target(t, idx, &target);
        }
        uint16_t bind_port = t->local_port;
        unsigned shard = 0;
        if (pinned_shard_mode && pinned_shard < 32u &&
            (t->spray_plan_pinned_shards > 0u || pinned_shard > 0u)) {
            shard = pinned_shard;
            if (shard == 0 && t->spray_plan_pass == 0 && !t->spray_local_ports[0])
                t->spray_local_ports[0] = t->local_port;
            bind_port = t->spray_local_ports[shard];
        } else if (pba_shards > 0) {
            shard = idx % (unsigned)pba_shards;
            if (shard == 0 && !t->spray_local_ports[0])
                t->spray_local_ports[0] = t->local_port;
            bind_port = t->spray_local_ports[shard];
        }
        op_socket fd = socket_bound(0, source_text(c, family), bind_port, 1);
        if (fd < 0) {
            if (errno == EMFILE || errno == ENFILE || errno == ENOBUFS)
                break;
            continue;
        }
        if ((pinned_shard_mode || pba_shards > 0) && shard < 32u && !t->spray_local_ports[shard])
            t->spray_local_ports[shard] = socket_port(fd);
        int open_ttl = tcp_punch_open_ttl_safe(c, t, idx);
        int low_ttl = (t->punch_role == TCP_PUNCH_OPENER) && t->initiator &&
                      t->spray_plan_pass == 0 && open_ttl > 0 && family == OP_FAM_V4 &&
                      !t->peer_tcp_dependent && !peer_is_local(&target);
        if (low_ttl)
            (void)op_set_ip_ttl(fd, open_ttl);
        if (op_connect(fd, &target.u.sa, target.len) && errno != EINPROGRESS) {
            op_close(fd);
            continue;
        }
        if (low_ttl)
            (void)op_set_ip_ttl(fd, TCP_PUNCH_DEFAULT_TTL);
        tcp_spray_keep(c, t, fd, now);
        ++injected;
    }
    if (micro_pace && injected >= 64u && t->spray_plan_cursor < t->spray_plan_total)
        t->spray_next_subburst_ns = mono() + 120000ull; /* 120 us sub-burst gap */
    else
        t->spray_next_subburst_ns = 0;
}
static int peer_heavy_spray_active(const fastp2p_client *c, int skip_index) {
    if (!c || skip_index < 0 || skip_index >= NT)
        return 0;
    uint64_t pid = c->tunnels[skip_index].peer_id;
    const char *pname = c->tunnels[skip_index].peer;
    for (int i = 0; i < NT; ++i) {
        if (i == skip_index || !c->tunnels[i].state)
            continue;
        const tunnel *o = &c->tunnels[i];
        int same_peer = (pid && o->peer_id == pid) || (pname[0] && !strcmp(o->peer, pname));
        if (!same_peer || o->transport != c->tunnels[skip_index].transport)
            continue;
        if (o->udp_candidate_count > UDP_PUNCH_ARRAY || o->spray_count > 0 || o->array_count > 0)
            return 1;
    }
    return 0;
}
static void tcp_punch_spray(fastp2p_client *c, int index) {
    tunnel *t = &c->tunnels[index];
    int family = t->family >= 0 ? t->family : OP_FAM_V4;
    tcp_spray_close(c, t);
    unsigned pass = t->spray_passes++;
    uint64_t now = mono();
    unsigned hold_ms = tcp_tunnel_spray_hold_ms(c, t);
    t->spray_until = now + (uint64_t)hold_ms * MS;
    int shared_peer_busy = peer_heavy_spray_active(c, index);
    if (t->peer_blade_count > 0) {
        unsigned avail = c->tcp_array_used < TCP_ARRAY_CLIENT_LIMIT
                             ? TCP_ARRAY_CLIENT_LIMIT - c->tcp_array_used
                             : 0;
        unsigned cap = tcp_tunnel_spray_cap(c, t);
        unsigned budget = avail < cap ? avail : cap;
        if (shared_peer_busy && budget > 64u)
            budget = 64u;
        unsigned per_blade = budget / t->peer_blade_count;
        if (per_blade < 1u)
            per_blade = 1u;
        double elapsed_s = (t->peer_blades_at && now > t->peer_blades_at)
                               ? (double)(now - t->peer_blades_at) / (double)NS
                               : 0.0;
        int aff = blade_affinity_index(c, t->peer_id, t->peer_blades, t->peer_blade_count, now);
        if (aff >= 0 && t->peer_blade_count >= 2u && budget >= t->peer_blade_count) {
            unsigned aff_slots = 0, per_other = 0;
            blade_affinity_split(budget, t->peer_blade_count, &aff_slots, &per_other);
            t->spray_affinity_blade = aff;
            t->spray_affinity_slots = aff_slots;
            t->spray_plan_per_blade = per_other;
            t->spray_plan_total = aff_slots + per_other * (t->peer_blade_count - 1u);
        } else {
            t->spray_affinity_blade = -1;
            t->spray_affinity_slots = 0;
            t->spray_plan_per_blade = per_blade;
            t->spray_plan_total = per_blade * t->peer_blade_count;
        }
        t->spray_plan_cursor = 0;
        t->spray_plan_pass = pass;
        t->spray_plan_elapsed_s = elapsed_s;
        tcp_spray_inject_batch(c, t, now);
        char note[224];
        snprintf(note, sizeof(note),
                 "TCP punch blade comb spray: planning %u held SYNs across %u blades (%u/blade, stride %u%s, elapsed %.2fs, pass %u)",
                 t->spray_plan_total, t->peer_blade_count, t->spray_plan_per_blade,
                 t->spray_affinity_blade >= 0 ? TCP_BLADE_AFFINITY_STRIDE : TCP_BLADE_STRIDE,
                 t->spray_affinity_blade >= 0 ? " [affinity]" : "", elapsed_s, pass + 1);
        emit(c, FASTP2P_EVENT_TUNNEL, t->id, 0, note);
        return;
    }
    if (tcp_peer_birthday(t)) {
        unsigned client_lim = tcp_client_array_limit_for(c, t);
        unsigned avail = c->tcp_array_used < client_lim
                             ? client_lim - c->tcp_array_used
                             : 0;
        unsigned cap = tcp_tunnel_spray_cap(c, t);
        unsigned budget = avail < cap ? avail : cap;
        if (shared_peer_busy && budget > 64u)
            budget = 64u;
        if (!budget)
            return;
        if (t->peer_pool_addr_count == 1 && t->peer_pool_span_count == 1 &&
            TCP_POOL_SPAN_MAX >= 2u && t->remote_ports[OP_FAM_V4] >= 1024u) {
            uint16_t rport = t->remote_ports[OP_FAM_V4];
            if ((int)rport < (int)t->peer_pool_lo[0] - 256 ||
                (int)rport > (int)t->peer_pool_hi[0] + 256) {
                int rdir = t->peer_pool_dir != 0 ? (t->peer_pool_dir > 0 ? 1 : -1) : 1;
                unsigned rrate = t->peer_tcp_rate ? t->peer_tcp_rate : 68u;
                int rhalf = (rport < 32768u && t->peer_pool_hi[0] < 33000u) ? 1 : 0;
                uint16_t rproj = tcp_dq_project_port(rport, rdir * (int32_t)((rrate + 1u) / 2u), rhalf);
                t->peer_pool_lo[1] = rproj > TCP_DUAL_QUEUE_BACK_PAD
                                         ? (uint16_t)(rproj - TCP_DUAL_QUEUE_BACK_PAD)
                                         : 1024u;
                t->peer_pool_hi[1] = (unsigned)rproj + TCP_DUAL_QUEUE_FWD_PAD <= 65535u
                                         ? (uint16_t)((unsigned)rproj + TCP_DUAL_QUEUE_FWD_PAD)
                                         : 65535u;
                t->peer_pool_span_count = 2u;
                if (t->peer_pool_dir == 0)
                    t->peer_pool_dir = 1;
            }
        }
        double cur_pool_elapsed = (t->peer_pool_learned_at && now > t->peer_pool_learned_at)
                                      ? (double)(now - t->peer_pool_learned_at) / (double)NS
                                      : 0.0;
        if (pass == 0)
            t->spray_launch_elapsed_s = cur_pool_elapsed;
        unsigned pool_prefix = tcp_birthday_pool_prefix(t, pass, budget);
        unsigned pinned_prefix = 0, pinned_targets = 0, pinned_shards = 0;
        if (tcp_pinned_pool_mode(c, t) && budget >= 256u) {
            /* A multi-engine ADM sequential peer (e.g. 58.220.188.10, 2-4 engines) pins its
             * T=0 external ports across all passes; hold >=5-6 local source shards open in
             * SYN_SENT across every span's T=0 window so the peer's step=5 coprime comb
             * crosses our contiguous [H..H+5] block with 100% Pigeonhole coverage. */
            unsigned spans = t->peer_pool_span_count;
            unsigned per_span = spans == 1u ? 64u : (spans == 2u ? 48u : (spans <= 4u ? 40u : 32u));
            pinned_targets = spans * per_span;
            unsigned max_pin_budget = spans == 1u ? ((budget * 7u) / 8u) : ((budget * 15u) / 16u);
            pinned_shards = max_pin_budget / pinned_targets;
            if (pinned_shards > 14u)
                pinned_shards = 14u;
            pinned_prefix = pinned_targets * pinned_shards;
            pool_prefix = pool_prefix > pinned_prefix ? (pool_prefix - pinned_prefix) : 0u;
        }
        if (tcp_peer_hashed_birthday_mode(c, t))
            t->tcp_comb_step_small = 1;
        unsigned anchor_prefix = 0;
        int peer_hashed_no_pool = t->peer_tcp_dest_hashed ||
                                  (t->peer_tcp_mapping == FP_TCP_MAP_UNPREDICTABLE &&
                                   t->peer_pool_span_count == 0 && t->peer_pool_addr_count == 0 &&
                                   t->peer_tcp_pba_hi <= t->peer_tcp_pba_lo);
        if (pass == 0 && pool_prefix == 0 && pinned_prefix == 0 && !peer_hashed_no_pool) {
            unsigned anchor_cap = budget / 3u < TCP_BIRTHDAY_ANCHOR_MAX
                                      ? budget / 3u
                                      : TCP_BIRTHDAY_ANCHOR_MAX;
            anchor_prefix = tcp_birthday_build_anchor_prefix(t, t->spray_anchor_ports, anchor_cap);
        }
        t->spray_plan_birthday = 1;
        t->spray_plan_anchor_prefix = anchor_prefix;
        t->spray_plan_pinned_prefix = pinned_prefix;
        t->spray_plan_pinned_targets = pinned_targets;
        t->spray_plan_pinned_shards = pinned_shards;
        t->spray_plan_pool_prefix = pool_prefix;
        t->spray_plan_pool_elapsed_s = cur_pool_elapsed;
        t->spray_plan_total = budget;
        t->spray_plan_cursor = 0;
        t->spray_plan_pass = pass;
        tcp_spray_inject_batch(c, t, now);
        op_addr target_addr = t->peer_pool_addr_count == 1 ? t->peer_pool_addrs[0] : t->peer_addr;
        char who[OP_ADDR_TEXT] = "?";
        op_addr_text(&target_addr, who, sizeof(who));
        unsigned total_passes = (tcp_hashed_vs_multiseq_mode(c, t) || tcp_multiseq_vs_hashed_mode(c, t))
                                    ? TCP_FAST_SYM_PASSES
                                    : TCP_SPRAY_PASSES;
        char note[224];
        snprintf(note, sizeof(note),
                 "TCP punch birthday spray: planning %u held SYNs to %s (pass %u/%u, anchor %u, pinned %u, pool prefix %u)",
                 t->spray_plan_total, who, pass + 1, total_passes,
                 anchor_prefix, pinned_prefix, pool_prefix);
        emit(c, FASTP2P_EVENT_TUNNEL, t->id, 0, note);
        return;
    }
    /* A peer that published its pool is reachable at any of (addresses x intervals); the
     * product covers exactly the space it told us about, which is a few thousand SYNs
     * instead of a lottery against the whole port range. */
    unsigned pool = tcp_pool_target_count(t);
    if (pool) {
        unsigned sent = 0;
        unsigned cap = tcp_tunnel_spray_cap(c, t);
        /* Every pass sprays the whole pool but holds a different slice of it, so the
         * kept sockets walk across all addresses over the passes. */
        unsigned start = (pass * cap) % pool;
        for (unsigned i = 0; i < pool; ++i) {
            op_addr target;
            if (tcp_pool_target(t, (start + i) % pool, &target))
                continue;
            op_socket fd = socket_bound(0, source_text(c, family), t->local_port, 1);
            if (fd < 0)
                continue;
            if (op_connect(fd, &target.u.sa, target.len) && errno != EINPROGRESS) {
                op_close(fd);
                continue;
            }
            tcp_spray_keep(c, t, fd, now);
            ++sent;
        }
        if (sent) {
            char note[224];
            snprintf(note, sizeof(note),
                     "TCP punch sprayed the peer's pool: %u targets over %u addresses and %u port spans (pass %u, holding %u)",
                     sent, t->peer_pool_addr_count, t->peer_pool_span_count, pass + 1, t->spray_count);
            emit(c, FASTP2P_EVENT_TUNNEL, t->id, 0, note);
        }
        return;
    }
    uint16_t base = tcp_spray_base(t, family);
    if (!base || !t->peer_addr.len)
        return;
    int low = 0, high = 0;
    tcp_spray_window(t, (int)base, &low, &high);
    unsigned sent = 0;
    for (int port = low; port <= high; ++port) {
        if (port == (int)base || port < 1 || port > 65535)
            continue;
        op_addr target = t->peer_addr;
        op_addr_set_port(&target, (uint16_t)port);
        /* Same local port as the advertised one: the peer's filter was opened
         * towards exactly that port, so this is the source it can reach. */
        op_socket fd = socket_bound(0, source_text(c, family), t->local_port, 1);
        if (fd < 0)
            continue;
        if (op_connect(fd, &target.u.sa, target.len) && errno != EINPROGRESS) {
            op_close(fd);
            continue;
        }
        /* The SYN created the mapping and the filter entry; a kept socket can also
         * complete a simultaneous open with the peer's own SYN. */
        tcp_spray_keep(c, t, fd, now);
        ++sent;
    }
    /* Name the window: "sprayed 8192 ports" alone cannot tell an aimed window from
     * one that started thousands of ports behind the peer. */
    if (sent) {
        char note[176];
        snprintf(note, sizeof(note), "TCP punch sprayed %u ports in %d-%d around the peer's %s %u",
                 sent, low, high, tcp_peer_unpredictable(t) ? "last observed port" : "advertised port",
                 (unsigned)base);
        emit(c, FASTP2P_EVENT_TUNNEL, t->id, 0, note);
    }
}

static unsigned tcp_sweep_chunk(void) {
    static unsigned ceiling;
    if (!ceiling) {
        ceiling = TCP_SWEEP_MAX;
        const char *text = getenv("FASTP2P_TCP_SWEEP");
        if (text && *text) {
            unsigned long value = strtoul(text, NULL, 10);
            if (value >= TCP_SWEEP_MIN && value <= 65535)
                ceiling = (unsigned)value;
        }
    }
    if (ceiling <= TCP_SWEEP_MIN)
        return TCP_SWEEP_MIN;
    return TCP_SWEEP_MIN + (unsigned)(random_id() % (ceiling - TCP_SWEEP_MIN + 1));
}
/* Walk a random window of the ephemeral range. A peer whose mapping moves per
 * destination allocates a port nobody can predict - least of all from the port the
 * gateway measured towards itself - so a window around that number is a lottery
 * against the whole range. Each round covers a different random slice, which is the
 * only way to reach it without sending a full-range scan every round. */
static void tcp_punch_sweep(fastp2p_client *c, int index) {
    tunnel *t = &c->tunnels[index];
    int family = t->family >= 0 ? t->family : OP_FAM_V4;
    if (!t->peer_addr.len)
        return;
    const unsigned low = 1024, high = 65535;
    const unsigned span = high - low;
    unsigned chunk = tcp_sweep_chunk();
    if (chunk > span)
        chunk = span;
    unsigned start = low + (unsigned)(random_id() % span);
    unsigned sent = 0;
    for (unsigned i = 0; i < chunk; ++i) {
        unsigned port = low + (start - low + i) % span;
        op_addr target = t->peer_addr;
        op_addr_set_port(&target, (uint16_t)port);
        /* Same local port as elsewhere: the mapping the peer has to hit stays put. */
        op_socket fd = socket_bound(0, source_text(c, family), t->local_port, 1);
        if (fd < 0)
            continue;
        (void)op_connect(fd, &target.u.sa, target.len);
        op_close(fd); /* the SYN is all that was needed */
        ++sent;
    }
    /* A carrier hands out its public address from a pool as well: the address the peer
     * announced (measured towards the gateway) is not always the one it uses towards us
     * - 223.104.85.219 answered a peer that had announced .223. A NAT that filters an
     * address it has not talked to answers the peer's SYN with an RST, which is exactly
     * the "Connection refused (listener down)" loop. One SYN per address of the peer's
     * /24, at the advertised port and from the same local port, teaches our NAT to let
     * that address back in; the peer's own SYN then reaches the listener we park next. */
    unsigned swept = 0;
    if (family == OP_FAM_V4 && t->remote_ports[OP_FAM_V4]) {
        uint16_t port = t->remote_ports[OP_FAM_V4];
        if (t->peer_pool_addr_count > 0 || t->peer_blade_count > 0) {
            for (unsigned i = 0; i < t->peer_pool_addr_count; ++i) {
                if (same_host(&t->peer_pool_addrs[i], &t->peer_addr))
                    continue;
                op_addr target = t->peer_pool_addrs[i];
                op_addr_set_port(&target, port);
                op_socket fd = socket_bound(0, source_text(c, family), t->local_port, 1);
                if (fd < 0)
                    continue;
                (void)op_connect(fd, &target.u.sa, target.len);
                op_close(fd);
                ++swept;
            }
            for (unsigned b = 0; b < t->peer_blade_count; ++b) {
                if (same_host(&t->peer_blades[b].addr, &t->peer_addr))
                    continue;
                int dup = 0;
                for (unsigned i = 0; i < t->peer_pool_addr_count; ++i)
                    if (same_host(&t->peer_pool_addrs[i], &t->peer_blades[b].addr)) {
                        dup = 1;
                        break;
                    }
                if (dup)
                    continue;
                op_addr target = t->peer_blades[b].addr;
                op_addr_set_port(&target, t->peer_blades[b].port ? t->peer_blades[b].port : port);
                op_socket fd = socket_bound(0, source_text(c, family), t->local_port, 1);
                if (fd < 0)
                    continue;
                (void)op_connect(fd, &target.u.sa, target.len);
                op_close(fd);
                ++swept;
            }
        } else {
            const char *sweep_env = getenv("FASTP2P_TCP_SWEEP_24");
            if (sweep_env && !strcmp(sweep_env, "1")) {
                uint32_t advertised = ntohl(t->peer_addr.u.in.sin_addr.s_addr);
                uint32_t base = advertised & 0xFFFFFF00u;
                for (unsigned host = 1; host <= 254; ++host) {
                    uint32_t address = base | host;
                    if (address == advertised)
                        continue;
                    op_addr target;
                    memset(&target, 0, sizeof(target));
                    target.u.in.sin_family = AF_INET;
                    target.u.in.sin_addr.s_addr = htonl(address);
                    target.u.in.sin_port = htons(port);
                    target.len = (op_socklen)sizeof(target.u.in);
                    op_socket fd = socket_bound(0, source_text(c, family), t->local_port, 1);
                    if (fd < 0)
                        continue;
                    (void)op_connect(fd, &target.u.sa, target.len);
                    op_close(fd);
                    ++swept;
                }
            }
        }
    }
    if (sent || swept) {
        char note[224];
        snprintf(note, sizeof(note),
                 "TCP punch sprayed %u ports from %u and swept %u addresses of the peer's /24",
                 sent, start, swept);
        emit(c, FASTP2P_EVENT_TUNNEL, t->id, 0, note);
    }
}
/* Dial the ports the peer's own allocator is about to use: the step it measured
 * towards the gateway is the step its mapping towards us takes, so each dial
 * opens our filter towards a port it will really appear from. */
static void tcp_predict_append_unique(uint16_t *out, unsigned *count, unsigned cap, int port) {
    if (port < 1 || port > 65535 || *count >= cap)
        return;
    uint16_t p = (uint16_t)port;
    for (unsigned i = 0; i < *count; ++i)
        if (out[i] == p)
            return;
    out[(*count)++] = p;
}
static unsigned tcp_predict_build_ports(const tunnel *t, uint16_t *out, unsigned cap) {
    if (!t || !t->peer_tcp_step || !t->peer_tcp_last_port || !out || !cap)
        return 0;
    unsigned count = 0;
    int dir = t->peer_tcp_step > 0 ? 1 : -1;
    unsigned shift = tcp_peer_drift_shift(t, mono());
    uint16_t rport = t->remote_ports[OP_FAM_V4];
    int dual_anchor = rport >= 1024u && abs((int)rport - (int)t->peer_tcp_last_port) > 256;
    int base_dense = t->peer_tcp_dependent ? TCP_PUNCH_PREDICT_SYMMETRIC : TCP_PUNCH_PREDICT_DENSE;
    int dense_each = dual_anchor ? (base_dense / 2) : base_dense;
    int opener_stride = 1;
    if (t->punch_role == TCP_PUNCH_OPENER && cap < 128u) {
        unsigned per_a = dual_anchor ? (cap / 2u ? cap / 2u : 1u) : cap;
        unsigned span_a = dual_anchor ? 160u : 256u;
        opener_stride = (int)(span_a / per_a);
        if (opener_stride < 1)
            opener_stride = 1;
        else if (opener_stride > 8)
            opener_stride = 8;
    }
    for (int d = 1; d <= dense_each && count < cap; ++d) {
        int step_d = (int)shift + d * opener_stride;
        int port_a = (int)t->peer_tcp_last_port + dir * step_d;
        if (port_a >= 1 && port_a <= 65535)
            tcp_predict_append_unique(out, &count, cap, port_a);
        else if (!dual_anchor)
            break;
        if (dual_anchor && count < cap) {
            int port_b = (int)rport + dir * step_d;
            if (port_b >= 1 && port_b <= 65535)
                tcp_predict_append_unique(out, &count, cap, port_b);
        }
    }
    for (int i = 1; i <= TCP_PUNCH_PREDICT_PORTS && count < cap; ++i) {
        int port = (int)t->peer_tcp_last_port + t->peer_tcp_step * i;
        if (port < 1 || port > 65535)
            break;
        tcp_predict_append_unique(out, &count, cap, port);
    }
    for (unsigned d = 1; d <= shift && count < cap; ++d) {
        int port = (int)t->peer_tcp_last_port + dir * (int)d;
        if (port < 1 || port > 65535)
            break;
        tcp_predict_append_unique(out, &count, cap, port);
    }
    if (t->peer_pool_span_count > 0 && t->peer_pool_addr_count <= 1) {
        unsigned pool_added = 0;
        unsigned per_span = TCP_PUNCH_PREDICT_POOL_CAP / t->peer_pool_span_count;
        if (per_span < 16u)
            per_span = 16u;
        for (unsigned s = 0; s < t->peer_pool_span_count && pool_added < TCP_PUNCH_PREDICT_POOL_CAP &&
                             count < cap;
             ++s) {
            uint16_t lo = t->peer_pool_lo[s], hi = t->peer_pool_hi[s];
            if (!lo || hi < lo)
                continue;
            unsigned width = (unsigned)hi - (unsigned)lo + 1u;
            unsigned start = dir > 0 && width > per_span ? (unsigned)hi - per_span + 1u : (unsigned)lo;
            unsigned end = dir < 0 && width > per_span ? (unsigned)lo + per_span - 1u : (unsigned)hi;
            for (unsigned p = start; p <= end && pool_added < TCP_PUNCH_PREDICT_POOL_CAP && count < cap;
                 ++p) {
                unsigned before = count;
                tcp_predict_append_unique(out, &count, cap, (int)p);
                if (count > before)
                    ++pool_added;
            }
        }
    }
    return count;
}
static unsigned tcp_predict_build_ports_pass(const tunnel *t, unsigned pass, uint64_t now,
                                             uint16_t *out, unsigned cap) {
    if (pass == 0)
        return tcp_predict_build_ports(t, out, cap);
    if (!t || !t->peer_tcp_step || !t->peer_tcp_last_port || !out || !cap)
        return 0;
    int dir = t->peer_tcp_step > 0 ? 1 : -1;
    uint64_t learned = t->peer_tcp_learned_at ? t->peer_tcp_learned_at : t->peer_pool_learned_at;
    double elapsed_s = (learned && now > learned) ? (double)(now - learned) / (double)NS : 0.0;
    if (elapsed_s < 0.0)
        elapsed_s = 0.0;
    else if (elapsed_s > 35.0)
        elapsed_s = 35.0;
    unsigned rate = t->peer_tcp_rate ? t->peer_tcp_rate : 60u;
    uint16_t rport = t->remote_ports[OP_FAM_V4];
    int dual_anchor = rport >= 1024u && abs((int)rport - (int)t->peer_tcp_last_port) > 256;
    unsigned spans = dual_anchor ? 2u : 1u;
    unsigned pass_adv;
    if (t->punch_role == TCP_PUNCH_OPENER) {
        unsigned rot = (unsigned)(elapsed_s / ((double)TCP_ARRAY_HOLD_MS / 1000.0) + 0.25);
        if (rot < pass)
            rot = pass;
        pass_adv = rot * (480u / spans);
    } else {
        pass_adv = pass * (280u / spans);
    }
    unsigned shift = (unsigned)((double)rate * elapsed_s + 0.5) + pass_adv;
    unsigned max_dense = t->peer_tcp_dependent ? (unsigned)TCP_PUNCH_PREDICT_SYMMETRIC
                                               : (unsigned)TCP_PUNCH_PREDICT_DENSE;
    unsigned target_n = cap < max_dense ? cap : max_dense;
    unsigned per_anchor = target_n / spans ? target_n / spans : 1u;
    int slot_stride = 1;
    if (t->punch_role == TCP_PUNCH_OPENER && per_anchor < 96u) {
        slot_stride = (int)((256u / spans) / per_anchor);
        if (slot_stride < 1)
            slot_stride = 1;
        else if (slot_stride > 8)
            slot_stride = 8;
    }
    unsigned count = 0;
    const int32_t back = 24;
    unsigned slide_cap = (t->peer_tcp_dependent && t->punch_role == TCP_PUNCH_AUTO && target_n >= 64u)
                             ? (target_n / 2u)
                             : target_n;
    for (int d = 0; count < slide_cap && d < (int)(slide_cap * 2u); ++d) {
        uint16_t base = (dual_anchor && (d & 1)) ? rport : t->peer_tcp_last_port;
        int slot = dual_anchor ? (d / 2) : d;
        int32_t delta = dir * ((int32_t)shift - back + slot * slot_stride);
        uint16_t port = (dir > 0 && base >= 1024u && base < 32768u && (int32_t)base + delta >= 32768 && (slot & 1))
                            ? udp_port_half_wrap_add(base, delta)
                            : tcp_port_wrap_add(base, delta);
        tcp_predict_append_unique(out, &count, target_n, (int)port);
    }
    if (count < target_n) {
        int32_t pin_back = t->initiator ? 4 : 16;
        for (int d = 0; count < target_n && d < (int)(target_n * 2u); ++d) {
            uint16_t base = (dual_anchor && (d & 1)) ? rport : t->peer_tcp_last_port;
            int slot = dual_anchor ? (d / 2) : d;
            int32_t delta = dir * (-pin_back + slot);
            uint16_t port = (dir > 0 && base >= 1024u && base < 32768u && (int32_t)base + delta >= 32768 && (slot & 1))
                                ? udp_port_half_wrap_add(base, delta)
                                : tcp_port_wrap_add(base, delta);
            tcp_predict_append_unique(out, &count, target_n, (int)port);
        }
    }
    return count;
}
static void tcp_punch_predict(fastp2p_client *c, int index) {
    tunnel *t = &c->tunnels[index];
    int family = t->family >= 0 ? t->family : OP_FAM_V4;
    if (!t->peer_tcp_step || !t->peer_tcp_last_port || !t->peer_addr.len)
        return;
    tcp_spray_close(c, t);
    unsigned pass = t->spray_passes++;
    uint64_t now = mono();
    unsigned hold_ms = tcp_tunnel_spray_hold_ms(c, t);
    t->spray_until = now + (uint64_t)hold_ms * MS;
    uint16_t ports[TCP_PUNCH_PREDICT_SYMMETRIC + TCP_PUNCH_PREDICT_PORTS + TCP_PUNCH_PREDICT_POOL_CAP];
    unsigned cap = (unsigned)(sizeof(ports) / sizeof(ports[0]));
    unsigned spray_cap = tcp_tunnel_spray_cap(c, t);
    if (spray_cap < cap)
        cap = spray_cap;
    unsigned avail = c->tcp_array_used < TCP_ARRAY_CLIENT_LIMIT
                         ? TCP_ARRAY_CLIENT_LIMIT - c->tcp_array_used
                         : 0;
    if (avail && avail < cap)
        cap = avail;
    unsigned count = tcp_predict_build_ports_pass(t, pass, now, ports, cap);
    int fresh_shards = (pass > 0 && t->punch_role == TCP_PUNCH_AUTO && t->peer_tcp_dependent &&
                        !tcp_own_pba_span(c, t) && !c->tcp_nat.family[OP_FAM_V4].addr_only_dep)
                           ? 4
                           : 0;
    unsigned sent = 0;
    for (unsigned i = 0; i < count; ++i) {
        op_addr target = t->peer_addr;
        op_addr_set_port(&target, ports[i]);
        uint16_t bind_port = t->local_port;
        unsigned shard = 0;
        if (fresh_shards > 0 && i >= count / 2u) {
            shard = i % (unsigned)fresh_shards;
            bind_port = t->spray_local_ports[shard];
        }
        op_socket fd = socket_bound(0, source_text(c, family), bind_port, 1);
        if (fd < 0)
            continue;
        if (fresh_shards > 0 && i >= count / 2u && !t->spray_local_ports[shard])
            t->spray_local_ports[shard] = socket_port(fd);
        if (op_connect(fd, &target.u.sa, target.len) && errno != EINPROGRESS) {
            op_close(fd);
            continue;
        }
        /* Keep the socket in SYN_SENT so an incoming SYN/SYN-ACK from the peer
         * completes simultaneous open instead of triggering a kernel RST. */
        tcp_spray_keep(c, t, fd, now);
        ++sent;
    }
    if (sent > 0) {
        char note[192];
        snprintf(note, sizeof(note),
                 "TCP punch predicted window: %u ports from %u (step %+d, pass %u, holding %u)",
                 sent, (unsigned)t->peer_tcp_last_port, t->peer_tcp_step, pass + 1, t->spray_count);
        emit(c, FASTP2P_EVENT_TUNNEL, t->id, 0, note);
    }
}
static int tcp_step_cross_eligible(int step, int strict) {
    int mag = step < 0 ? -step : step;
    if (mag == 1)
        return 1;
    return strict && mag >= 2 && mag <= 16;
}
static int tcp_both_stepped(const tunnel *t) {
    return t && t->family == OP_FAM_V4 && !t->lan && !peer_is_local(&t->peer_addr) &&
           tcp_step_cross_eligible(t->tcp_step, t->tcp_step_strict) &&
           tcp_step_cross_eligible(t->peer_tcp_step, t->peer_tcp_step_strict);
}
static int tcp_punch_open_ttl(void) {
    const char *text = getenv("FASTP2P_TCP_OPEN_TTL");
    if (text && *text) {
        char *end = NULL;
        long v = strtol(text, &end, 10);
        if (end && *end == '\0' && v >= 0 && v <= 64)
            return (int)v;
    }
    return TCP_PUNCH_OPEN_TTL;
}
static int tcp_punch_open_ttl_safe(const fastp2p_client *c, const tunnel *t, unsigned pkt_idx) {
    int base_ttl = tcp_punch_open_ttl();
    if (base_ttl <= 0)
        return 0;
    if (!fastp2p_env_enabled("FASTP2P_DUAL_OPEN_TTL", 1) || !c || !t)
        return base_ttl;
    const char *env_override = getenv("FASTP2P_TCP_OPEN_TTL");
    if (env_override && *env_override)
        return base_ttl;
    if (c->cgn_hop_calibrated && (int)c->cgn_hop_dist + 2 > base_ttl) {
        int deep_ttl = (int)c->cgn_hop_dist + 2;
        if (deep_ttl > 12)
            deep_ttl = 12;
        if (t->peer_e2e_hops > 4u) {
            int safe_ceil = (int)t->peer_e2e_hops - 2;
            if (deep_ttl > safe_ceil)
                deep_ttl = safe_ceil;
        }
        if (deep_ttl < base_ttl)
            deep_ttl = base_ttl;
        return (pkt_idx & 1u) == 0u ? base_ttl : deep_ttl;
    }
    return base_ttl;
}
static unsigned tcp_cross_build_ports(const tunnel *t, unsigned pass_offset, uint16_t *out,
                                        unsigned cap) {
    if (!t || !t->peer_tcp_step || !t->peer_tcp_last_port || !out || cap < 4)
        return 0;
    int step = t->peer_tcp_step;
    unsigned step_mag = (unsigned)(step < 0 ? -step : step);
    unsigned half = TCP_CROSS_HALF;
    if (cap < half * 2u)
        half = (cap / 2u) & ~1u;
    if (!half)
        return 0;
    unsigned drift_ports = tcp_peer_drift_shift(t, mono());
    unsigned drift_steps = (drift_ports + step_mag / 2u) / step_mag;
    int32_t total_steps = (int32_t)(drift_steps + pass_offset);
    uint16_t base = tcp_port_wrap_add(t->peer_tcp_last_port, (int32_t)step * total_steps);
    unsigned count = 0;
    if (t->initiator) {
        for (unsigned i = 1; i <= half * 2u && count < cap; ++i)
            out[count++] = tcp_port_wrap_add(base, (int32_t)step * (int32_t)i);
    } else {
        for (unsigned j = 1; j <= half && count < cap; ++j)
            out[count++] = tcp_port_wrap_add(base, (int32_t)step * (int32_t)(half + 1u - j));
        for (unsigned j = half + 1u; j <= half * 2u && count < cap; ++j)
            out[count++] = tcp_port_wrap_add(base, (int32_t)step * (int32_t)(3u * half + 2u - j));
    }
    return count;
}
static void tcp_punch_cross_stepped(fastp2p_client *c, int index, uint64_t now) {
    tunnel *t = &c->tunnels[index];
    int family = t->family >= 0 ? t->family : OP_FAM_V4;
    tcp_spray_close(c, t);
    unsigned pass = t->spray_passes++;
    unsigned hold_ms = tcp_tunnel_spray_hold_ms(c, t);
    t->spray_until = now + (uint64_t)hold_ms * MS;
    uint16_t ports[TCP_CROSS_HALF * 2u];
    unsigned cap = (unsigned)(sizeof(ports) / sizeof(ports[0]));
    unsigned budget = tcp_tunnel_spray_cap(c, t);
    if (budget < cap)
        cap = budget;
    unsigned avail = c->tcp_array_used < TCP_ARRAY_CLIENT_LIMIT
                         ? TCP_ARRAY_CLIENT_LIMIT - c->tcp_array_used
                         : 0;
    if (avail < cap)
        cap = avail;
    unsigned half = TCP_CROSS_HALF;
    if (cap < half * 2u)
        half = (cap / 2u) & ~1u;
    /* Each prior pass spent 2*half external ports on both NAT4 allocators. */
    unsigned pass_offset = pass * (half * 2u);
    unsigned count = tcp_cross_build_ports(t, pass_offset, ports, cap);
    int base_open_ttl = tcp_punch_open_ttl();
    int low_ttl = t->initiator && pass == 0 && base_open_ttl > 0 && !peer_is_local(&t->peer_addr);
    unsigned sent = 0;
    for (unsigned i = 0; i < count; ++i) {
        op_addr target = t->peer_addr;
        op_addr_set_port(&target, ports[i]);
        op_socket fd = socket_bound(0, source_text(c, family), t->local_port, 1);
        if (fd < 0)
            continue;
        if (low_ttl)
            (void)op_set_ip_ttl(fd, tcp_punch_open_ttl_safe(c, t, i));
        if (op_connect(fd, &target.u.sa, target.len) && errno != EINPROGRESS) {
            op_close(fd);
            continue;
        }
        if (low_ttl)
            (void)op_set_ip_ttl(fd, TCP_PUNCH_DEFAULT_TTL);
        unsigned before = t->spray_count;
        tcp_spray_keep(c, t, fd, now);
        if (t->spray_count > before)
            ++sent;
    }
    if (sent > 0) {
        char note[192];
        snprintf(note, sizeof(note),
                 "TCP punch cross-stepped window: %u held SYNs from %u (step %+d, %s, pass %u/%u)",
                 sent, (unsigned)t->peer_tcp_last_port, t->peer_tcp_step,
                 low_ttl ? "low-ttl" : "normal-ttl", pass + 1, TCP_CROSS_PASSES);
        emit(c, FASTP2P_EVENT_TUNNEL, t->id, 0, note);
    }
}
/* A cone mapping has one reachable port, so that side opens the window; a
 * destination-dependent side cannot be dialled at all and keeps dialling the cone
 * side's stable port. Equal or unknown types keep the symmetric behaviour, and a
 * role the gateway assigned always wins. */
static int punch_role_decide(const fastp2p_client *c, const tunnel *t) {
    int mine = c->tcp_nat.family[OP_FAM_V4].type;
    int mine_stable = (mine == FP_NAT_STABLE || t->tcp_mapping == FP_TCP_MAP_STABLE);
    int peer_stable = (t->peer_tcp_mapping == FP_TCP_MAP_STABLE);
    uint16_t own_lo = t->tcp_own_pba_lo, own_hi = t->tcp_own_pba_hi;
    if (own_hi <= own_lo)
        (void)detect_tcp_pba_block(c, t, &own_lo, &own_hi);
    int own_pba = own_hi > own_lo;
    int peer_pba = t->peer_tcp_pba_hi > t->peer_tcp_pba_lo;
    /* Address-Dependent Mapping (ADM) shares one external port across all SYNs
     * to the peer IP, so it can act as OPENER when either its step or PBA block is known. */
    int mine_addr_easy = (mine == FP_NAT_DEPENDENT && c->tcp_nat.family[OP_FAM_V4].addr_only_dep &&
                          ((t->tcp_step != 0 && t->tcp_last_port != 0) || own_pba));
    int peer_addr_easy = (t->peer_tcp_addr_only &&
                          ((t->peer_tcp_step != 0 && t->peer_tcp_last_port != 0) || peer_pba));
    int own_compact = own_pba && (unsigned)(own_hi - own_lo + 1u) <= 256u;
    int peer_compact = peer_pba && (unsigned)(t->peer_tcp_pba_hi - t->peer_tcp_pba_lo + 1u) <= 256u;
    if (fastp2p_env_enabled("FASTP2P_AUTO_SOLVER_LOCK", 1) && tcp_both_stepped(t))
        return TCP_PUNCH_AUTO;
    if (t->punch_role) {
        /* When both ends are destination-dependent (neither is stable), an OPENER/DIALER
         * division works if the OPENER is ADM (with step or PBA) or has a compact PBA block;
         * otherwise fall back to symmetric dual-spray instead of stalling. */
        if (mine == FP_NAT_DEPENDENT && !mine_stable && t->peer_tcp_dependent && !peer_stable) {
            if (t->punch_role == TCP_PUNCH_OPENER && !mine_addr_easy && !own_compact)
                return TCP_PUNCH_AUTO;
            if (t->punch_role == TCP_PUNCH_DIALER && !peer_addr_easy && !peer_compact)
                return TCP_PUNCH_AUTO;
        }
        return t->punch_role;
    }
    if (mine_stable && t->peer_tcp_dependent && !peer_stable)
        return TCP_PUNCH_OPENER;
    if (!mine_stable && mine == FP_NAT_DEPENDENT && peer_stable)
        return TCP_PUNCH_DIALER;
    if (mine_addr_easy && t->peer_tcp_dependent && !peer_stable && !peer_addr_easy)
        return TCP_PUNCH_OPENER;
    if (!mine_stable && !mine_addr_easy && mine == FP_NAT_DEPENDENT && peer_addr_easy)
        return TCP_PUNCH_DIALER;
    if (own_compact && mine == FP_NAT_DEPENDENT && !mine_stable &&
        t->peer_tcp_dependent && !peer_stable && !peer_compact && !peer_addr_easy)
        return TCP_PUNCH_OPENER;
    if (peer_compact && mine == FP_NAT_DEPENDENT && !mine_stable &&
        !own_compact && !mine_addr_easy)
        return TCP_PUNCH_DIALER;
    return TCP_PUNCH_AUTO;
}
static const char *punch_strerror(int err) {
    switch (err) {
    case 0:
        return "unknown";
    case ECONNREFUSED:
        return "Connection refused";
    case ETIMEDOUT:
        return "Connection timed out";
    case ECONNRESET:
        return "Connection reset";
    case ECONNABORTED:
        return "Connection aborted";
    case EHOSTUNREACH:
        return "No route to host";
    case ENETUNREACH:
        return "Network unreachable";
    case EADDRINUSE:
        return "Address in use";
    case EADDRNOTAVAIL:
        return "Address not available";
    default:
        return strerror(err);
    }
}
static void tcp_punch_failed(fastp2p_client *c, int index, uint64_t now) {
    tunnel *t = &c->tunnels[index];
    int saved = errno;
    /* A gateway-assigned plan can arrive with the offer or the reply. */
    t->punch_role = punch_role_decide(c, t);
    /* One line per attempt turned a stuck round into hundreds of log lines on a
     * device whose log is capped. The first few and every tenth attempt keep the
     * failure visible without flooding it. */
    if (t->tcp_attempts <= 3 || t->tcp_attempts % 10 == 0) {
        char note[128];
        snprintf(note, sizeof(note), "TCP punch attempt %u failed: %s (listener %s)",
                 t->tcp_attempts, punch_strerror(saved),
                 t->listen_fd >= 0 ? "up" : "down");
        emit(c, FASTP2P_EVENT_TUNNEL, t->id, 0, note);
    }
    if (t->fd >= 0) {
        if (t->fd_syn_recv_ext) {
            struct linger lg = {1, 0};
            (void)op_setsockopt(t->fd, SOL_SOCKET, SO_LINGER, &lg, sizeof(lg));
        }
        op_close(t->fd);
    }
    t->fd = -1;
    t->fd_syn_recv_ext = 0;
    if (t->punch_role == TCP_PUNCH_DIALER) {
        /* The peer owns the window: keep dialling its stable port for as long as
         * it listens, instead of spending the round guessing its mapping. */
        if (saved == ETIMEDOUT)
            ++t->tcp_timeouts;
        else
            t->tcp_timeouts = 0;
        t->tcp_scan = 0; /* one target, no walk: the peer's port is stable */
        if (t->tcp_timeouts >= TCP_DIALER_SILENT_LIMIT) {
            close_tunnel(c, index, "TCP punch window closed; retrying with a fresh mapping");
            return;
        }
        t->tcp_retry_at = now + (TCP_PUNCH_RETRY_MS + random_id() % TCP_PUNCH_RETRY_JITTER_MS) * MS;
        return;
    }
    /* A refused dial comes back in a few milliseconds, so retrying it is nearly
     * free and the peer may still answer: keep dialling for the whole window.
     * The exception is a destination-dependent peer with a measured step: the
     * port it published to the gateway is already stale, so even an RST means
     * dial the predicted window and park listening after a few attempts. */
    int peer_kind = tcp_peer_kind(t);
    int stepped_local = tcp_local_stepped_vs_unpredictable(t);
    int stale_refused = saved == ECONNREFUSED && peer_kind == TCP_PEER_MOVES &&
                        t->peer_tcp_step != 0 && !t->lan && !peer_is_local(&t->peer_addr);
    if (saved == ETIMEDOUT || stale_refused) {
        ++t->tcp_timeouts;
        /* Silent dials: walk the window around the reported port, because the
         * peer's mapping for our destination is not the one it reported. The
         * window wraps so a later pass retries the same ports, which also keeps
         * our own NAT filter open towards them. A stable peer is the exception:
         * its reported port is the reachable one, so there is no window to walk. */
        if (saved == ETIMEDOUT && peer_kind != TCP_PEER_STABLE && !stepped_local) {
            if (t->tcp_scan < TCP_PUNCH_SCAN)
                ++t->tcp_scan;
            else
                t->tcp_scan = 0;
        }
    } else {
        t->tcp_timeouts = 0;
        t->tcp_scan = 0; /* the peer's NAT answered: its reported port is live */
    }
    /* A destination-dependent peer makes every dial towards it a guess, so the
     * reported port gets only a few attempts: each second spent dialling is a
     * second its own SYN is filtered. A cone peer keeps the longer walk because
     * its reported port is usually the reachable one. */
    unsigned limit = t->punch_role == TCP_PUNCH_OPENER ? TCP_OPENER_QUICK_ATTEMPTS
                   : stepped_local                     ? TCP_PUNCH_STEPPED_DIAL_ATTEMPTS
                   : peer_kind == TCP_PEER_MOVES       ? TCP_PUNCH_QUICK_ATTEMPTS
                   : peer_kind == TCP_PEER_STABLE      ? TCP_PUNCH_STABLE_ATTEMPTS
                                                       : TCP_PUNCH_STALE_ATTEMPTS;
    if (t->tcp_timeouts >= limit) {
        if (peer_kind == TCP_PEER_MOVES) {
            /* Open our filter before parking: a listener cannot bind next to the
             * spray sockets, so the spray has to go first. With a measured step
             * the window is the ones the peer will really use. */
            int predicted = t->peer_tcp_step != 0;
            if (predicted)
                tcp_punch_predict(c, index);
            else {
                /* When the peer published its measured pool, spray that pool without
                 * immediately polluting our NAT conntrack table with a blind /24 sweep. */
                tcp_punch_spray(c, index);
                if (!tcp_pool_target_count(t) && !tcp_peer_birthday(t))
                    tcp_punch_sweep(c, index);
            }
            int listened = tcp_punch_listen_try(c, index, 0) == 0;
            if (listened || t->spray_count > 0) {
                emit(c, FASTP2P_EVENT_TUNNEL, t->id, 0, predicted
                     ? (listened
                            ? "TCP mapping changes per destination; dialled the predicted window and parked listening"
                            : "TCP mapping changes per destination; holding predicted window SYNs (listener unavailable)")
                     : (listened
                            ? "TCP mapping changes per destination; sprayed its port range and parked listening"
                            : "TCP mapping changes per destination; holding sprayed SYNs (listener unavailable)"));
                {
                    /* The number that decides whether waiting is worth anything: zero
                     * inbound for a whole window means the path in front of this host
                     * never returns anything, so no amount of spraying will help. */
                    char note[192];
                    snprintf(note, sizeof(note),
                             "punch parked on port %u; inbound connections so far: %u",
                             (unsigned)t->local_port, c->inbound_seen);
                    emit(c, FASTP2P_EVENT_TUNNEL, t->id, 0, note);
                }
                t->tcp_retry_at = 0;
                t->tcp_timeouts = 0;
                /* Cover the peer's whole dial window, not the rest of ours. */
                t->deadline = now + 30 * NS;
                return;
            }
        }
        close_tunnel(c, index, "TCP punch target does not answer; retrying with a fresh mapping");
        return;
    }
    /* The old budget-based listen fallback: a NAT that answers keeps the round
     * alive until the attempt budget is spent, then the socket is parked on the
     * mapped port instead of dialling further. */
    if (t->tcp_attempts >= TCP_PUNCH_ATTEMPTS_RESPONDER) {
        t->tcp_retry_at = 0;
        (void)tcp_punch_listen(c, index);
    } else
        t->tcp_retry_at = now + (TCP_PUNCH_RETRY_MS + random_id() % TCP_PUNCH_RETRY_JITTER_MS) * MS;
}

/* --- Dialler-side source-port array (TCP, destination-dependent peer) ------
 * The peer publishes one stable endpoint we may dial, but its NAT rewrites our
 * source port per destination, so which of our external ports it will accept is
 * not something it can tell us. Opening N local ports at once makes N candidate
 * external ports: the cone side's spray then only has to cover any one of them,
 * and a hit is a completed connection on whichever socket it landed on. Only the
 * dialling side builds one - the opener's job is the opposite (open its own
 * filter and listen). */
/* Ceiling for one tunnel's array: FASTP2P_TCP_ARRAY (1..512) or the built-in
 * maximum, so the ladder can widen by itself on a host nobody configured. */
static unsigned tcp_array_config_width(void) {
    static unsigned width;
    if (width)
        return width;
    width = TCP_PUNCH_ARRAY_LIMIT;
    const char *text = getenv("FASTP2P_TCP_ARRAY");
    if (text && *text) {
        unsigned long value = strtoul(text, NULL, 10);
        if (value >= 1 && value <= TCP_PUNCH_ARRAY_LIMIT)
            width = (unsigned)value;
    }
    return width;
}
/* Width of the next rotation: double, never past the configured ceiling. Zero
 * current width asks for the starting width, which is the smaller of the default
 * and the ceiling so a lowered ceiling still applies immediately. */
static unsigned tcp_array_next_width(unsigned width, unsigned ceiling) {
    if (!ceiling)
        return 0;
    if (!width)
        return ceiling < TCP_PUNCH_ARRAY ? ceiling : TCP_PUNCH_ARRAY;
    if (width >= ceiling)
        return ceiling;
    unsigned next = width * 2;
    return next > ceiling ? ceiling : next;
}
static void tcp_array_close(fastp2p_client *c, tunnel *t) {
    if (t->array) {
        for (unsigned i = 0; i < t->array_count; ++i)
            if (t->array[i] >= 0)
                op_close(t->array[i]);
        free(t->array);
        t->array = NULL;
    }
    if (t->array_slots) {
        c->tcp_array_used = c->tcp_array_used > t->array_slots ? c->tcp_array_used - t->array_slots : 0;
        t->array_slots = 0;
    }
    t->array_count = 0;
    t->array_until = 0;
}
/* Arm one rotation. Returns 0 when at least two sockets are dialling. */
static int tcp_array_open(fastp2p_client *c, tunnel *t, uint64_t now) {
    tcp_array_close(c, t);
    int family = t->family >= 0 && t->family < OP_FAM_COUNT ? t->family : OP_FAM_V4;
    uint16_t target_port = t->remote_ports[family];
    if (!target_port || !t->peer_addr.len)
        return -1;
    unsigned ceiling = tcp_array_config_width();
    unsigned width = t->array_width ? t->array_width : tcp_array_next_width(0, ceiling);
    if (width > ceiling)
        width = ceiling;
    if (c->tcp_array_used >= TCP_ARRAY_CLIENT_LIMIT)
        return -1;
    if (width > TCP_ARRAY_CLIENT_LIMIT - c->tcp_array_used)
        width = TCP_ARRAY_CLIENT_LIMIT - c->tcp_array_used;
    if (width < 2)
        return -1;
    op_socket *fds = calloc(width, sizeof(*fds));
    if (!fds)
        return -1;
    op_addr target = t->peer_addr;
    op_addr_set_port(&target, target_port);
    int sweep_peer_pba = (t->peer_tcp_pba_hi > t->peer_tcp_pba_lo) &&
                         t->peer_tcp_mapping != FP_TCP_MAP_STABLE && !t->peer_tcp_addr_only;
    unsigned pba_span = sweep_peer_pba ? (unsigned)(t->peer_tcp_pba_hi - t->peer_tcp_pba_lo + 1u) : 0u;
    uint16_t pba_a1 = 0, pba_a2 = 0;
    if (sweep_peer_pba) {
        if (t->peer_tcp_pba_tip1 >= t->peer_tcp_pba_lo && t->peer_tcp_pba_tip1 <= t->peer_tcp_pba_hi)
            pba_a1 = t->peer_tcp_pba_tip1;
        else if (t->peer_tcp_last_port >= t->peer_tcp_pba_lo && t->peer_tcp_last_port <= t->peer_tcp_pba_hi)
            pba_a1 = t->peer_tcp_last_port;
        if (t->peer_tcp_pba_tip2 >= t->peer_tcp_pba_lo && t->peer_tcp_pba_tip2 <= t->peer_tcp_pba_hi &&
            t->peer_tcp_pba_tip2 != pba_a1)
            pba_a2 = t->peer_tcp_pba_tip2;
        else if (target_port >= t->peer_tcp_pba_lo && target_port <= t->peer_tcp_pba_hi &&
                 (!pba_a1 || abs((int)target_port - (int)pba_a1) > 16))
            pba_a2 = target_port;
        else if (pba_a1 && t->peer_tcp_last_port >= t->peer_tcp_pba_lo &&
                 t->peer_tcp_last_port <= t->peer_tcp_pba_hi &&
                 abs((int)t->peer_tcp_last_port - (int)pba_a1) > 16)
            pba_a2 = t->peer_tcp_last_port;
    }
    unsigned anchor_n = (sweep_peer_pba && width >= pba_span * 2u && (pba_a1 || pba_a2))
                            ? (pba_span <= 256u ? (width * 3u) / 4u : width / 2u)
                            : 0u;
    unsigned rot_idx = t->tcp_attempts > 0 ? (t->tcp_attempts - 1u) : 0u;
    unsigned op_pass = rot_idx / 2u;
    uint16_t pba_mid = pba_span >= 128u ? (uint16_t)(t->peer_tcp_pba_lo + pba_span / 2u) : 0;
    int split_halves = (pba_a1 && pba_a2 && pba_mid &&
                        ((pba_a1 < pba_mid && pba_a2 >= pba_mid) ||
                         (pba_a2 < pba_mid && pba_a1 >= pba_mid)));
    unsigned opened = 0;
    for (unsigned i = 0; i < width; ++i) {
        /* A fresh local port per socket is the mechanism itself: each one gets its
         * own mapping, hence its own external port for the peer to answer. */
        op_socket fd = socket_bound(0, source_text(c, family), 0, BIND_REUSE_PORT);
        if (fd < 0)
            break;
        if (sweep_peer_pba) {
            uint16_t dst_p;
            if (i < anchor_n && pba_span) {
                /* Sweep the compact-PBA opener's active pointer tips [tip+4..tip+10]
                 * with slope -2 mod 7: since gcd(1 - (-2), 7) = gcd(3, 7) = 1, a 7-port
                 * ascending +1 run on the opener intersects 4 + (5 * step_k) % 7 at an
                 * exact integer 5-tuple (m, w) for 100% of drift phases! */
                unsigned both = (pba_a1 && pba_a2) ? 1u : 0u;
                uint16_t base = both ? ((i & 1u) ? pba_a2 : pba_a1)
                                     : (pba_a1 ? pba_a1 : pba_a2);
                unsigned step_k = both ? (i / 2u) : i;
                unsigned cyc = step_k / 7u;
                unsigned off = op_pass * 18u + 4u + ((step_k * 5u) % 7u);
                if (split_halves && (cyc & 1u) && (pba_span / 2u) >= 32u) {
                    unsigned hspan = pba_span / 2u;
                    uint16_t hlo = base < pba_mid ? t->peer_tcp_pba_lo : pba_mid;
                    dst_p = (uint16_t)(hlo + (((unsigned)(base - hlo) + off) % hspan));
                } else {
                    dst_p = (uint16_t)(t->peer_tcp_pba_lo +
                                       (((unsigned)(base - t->peer_tcp_pba_lo) + off) % pba_span));
                }
            } else if (pba_span > 0u && pba_span <= 512u) {
                dst_p = tcp_birthday_port(t, (t->tcp_birthday_cursor++) % pba_span);
            } else {
                dst_p = tcp_birthday_port(t, t->tcp_birthday_cursor++);
            }
            op_addr_set_port(&target, dst_p);
        }
        if (op_connect(fd, &target.u.sa, target.len) && errno != EINPROGRESS) {
            op_close(fd);
            continue;
        }
        fds[opened++] = fd;
    }
    if (opened < 2) {
        for (unsigned i = 0; i < opened; ++i)
            op_close(fds[i]);
        free(fds);
        return -1;
    }
    t->array = fds;
    t->array_count = opened;
    t->array_slots = opened;
    t->array_width = width;
    c->tcp_array_used += opened;
    if (t->pool_blade_count == 0)
        c->tcp_prev_self_syns += opened;
    t->array_until = now + TCP_ARRAY_HOLD_MS * MS;
    t->array_syn_recv_ext = 0;
    /* One line per round, not per rotation: a refused rotation turns over in tens
     * of milliseconds and would otherwise bury the log. */
    if (t->tcp_attempts <= 1) {
        char where[OP_ADDR_TEXT + 8], note[192];
        op_addr_text(&target, where, sizeof(where));
        snprintf(note, sizeof(note), "TCP punch array: %u source ports dial %s:%u (next %u)", opened,
                 where, (unsigned)target_port, tcp_array_next_width(width, ceiling));
        emit(c, FASTP2P_EVENT_TUNNEL, t->id, 0, note);
    }
    return 0;
}
/* Adopt the socket that connected: the rest of the rotation is worthless and the
 * tunnel continues exactly as it does after a single successful dial. */
static void tcp_array_adopt(fastp2p_client *c, int index, op_socket fd, uint64_t now) {
    tunnel *t = &c->tunnels[index];
    {
        op_addr connected_peer;
        if (!op_addr_peername(fd, &connected_peer)) {
            op_addr_normalize(&connected_peer);
            blade_affinity_note(c, t->peer_id, &connected_peer, now);
        }
    }
    for (unsigned i = 0; i < t->array_count; ++i)
        if (t->array[i] == fd) {
            t->array[i] = -1; /* keep the winner out of the close sweep */
            break;
        }
    tcp_array_close(c, t);
    if (t->fd >= 0 && t->fd != fd)
        op_close(t->fd);
    t->fd = fd;
    t->state = T_HANDSHAKE;
    t->deadline = now + 10 * NS;
    /* Same ownership rule as a single dial: the winner owns the link, so a
     * listener still parked for the other direction is closed. */
    if (!t->server && t->listen_fd >= 0) {
        op_close(t->listen_fd);
        t->listen_fd = -1;
    }
    uint8_t id[8];
    op_put64(id, t->id);
    tframe(t, TUN_HELLO, id, sizeof(id));
    emit(c, FASTP2P_EVENT_TUNNEL, t->id, 0, "TCP punch array connected on one of its source ports");
}
/* Inspect a non-blocking TCP punch socket right before reaping it on a pass
 * boundary: 2 = ESTABLISHED (adopt immediately), 1 = SYN_RECV (peer's SYN already
 * crossed ours and SYN+ACK is in flight; closing now would emit a kernel RST and
 * tear down the peer's newly established socket ~1 RTT later), 0 = SYN_SENT/dead. */
static int tcp_socket_handshake_state(op_socket fd) {
    if (fd < 0)
        return 0;
    op_pollfd pfd;
    pfd.fd = fd;
    pfd.events = POLLIN | POLLOUT;
    pfd.revents = 0;
    if (op_poll(&pfd, 1, 0) > 0 && pfd.revents) {
        int ready = connect_ready(fd);
        if (ready > 0)
            return 2;
        if (ready < 0)
            return 0;
    }
#if (defined(__linux__) || defined(__ANDROID__)) && defined(TCP_INFO)
    struct tcp_info ti;
    memset(&ti, 0, sizeof(ti));
    socklen_t ti_len = (socklen_t)sizeof(ti);
    if (getsockopt((int)fd, IPPROTO_TCP, TCP_INFO, &ti, &ti_len) == 0) {
        if (ti.tcpi_state == 1u) /* TCP_ESTABLISHED */
            return 2;
        if (ti.tcpi_state == 3u) /* TCP_SYN_RECV */
            return 1;
    }
#endif
    return 0;
}
/* Poll the armed rotation. 1 = adopted, -1 = rotation spent (the ordinary attempt
 * bookkeeping has run), 0 = still dialling. */
static int tcp_array_tick(fastp2p_client *c, int index, uint64_t now) {
    tunnel *t = &c->tunnels[index];
    if (!t->array || !t->array_count)
        return 0;
    int refused = 0, live = 0, done = 0;
    /* One poll per chunk of 64 sockets instead of one getsockopt per socket: an
     * armed rotation of 512 sockets is polled every step, and on a phone that is
     * the difference between eight syscalls and five hundred. A socket that a
     * connect legitimately dropped reports itself here as refused. */
    op_pollfd fds[64];
    unsigned slots[64];
    for (unsigned base = 0; base < t->array_count && !done; base += 64) {
        unsigned n = 0;
        for (unsigned i = base; i < t->array_count && n < 64; ++i) {
            if (t->array[i] < 0)
                continue;
            fds[n].fd = t->array[i];
            fds[n].events = POLLIN | POLLOUT;
            fds[n].revents = 0;
            slots[n++] = i;
        }
        if (!n)
            continue;
        if (op_poll(fds, n, 0) < 0) {
            /* A failed poll says nothing about the sockets themselves: keep them
             * and let the rotation deadline decide. */
            live += (int)n;
            continue;
        }
        for (unsigned k = 0; k < n; ++k) {
            op_socket fd = t->array[slots[k]];
            if (!fds[k].revents) {
                ++live;
                continue;
            }
            int ready = connect_ready(fd);
            if (ready > 0) {
                tcp_array_adopt(c, index, fd, now);
                done = 1;
                break;
            }
            if (ready < 0) {
                /* One refusal is enough to know the peer's endpoint is live;
                 * silence means filtered, and the two lead to different retries. */
                if (errno == ECONNREFUSED)
                    refused = 1;
                op_close(fd);
                t->array[slots[k]] = -1;
                continue;
            }
            ++live;
        }
    }
    if (done)
        return 1;
    if (live && now < t->array_until)
        return 0;
    if (live) {
        int any_syn_recv = 0;
        for (unsigned i = 0; i < t->array_count; ++i) {
            if (t->array[i] < 0)
                continue;
            int hs = tcp_socket_handshake_state(t->array[i]);
            if (hs == 2) {
                tcp_array_adopt(c, index, t->array[i], now);
                return 1;
            }
            if (hs == 1)
                any_syn_recv = 1;
        }
        if (any_syn_recv && !t->array_syn_recv_ext) {
            t->array_syn_recv_ext = 1;
            t->array_until = now + 400 * MS;
            t->tcp_attempt_deadline = t->array_until;
            return 0;
        }
    }
    unsigned ceiling = tcp_array_config_width();
    unsigned wider = tcp_array_next_width(t->array_width, ceiling);
    tcp_array_close(c, t);
    if (wider > t->array_width) {
        char note[128];
        snprintf(note, sizeof(note), "TCP punch array widened to %u source ports", wider);
        emit(c, FASTP2P_EVENT_TUNNEL, t->id, 0, note);
        t->array_width = wider;
    }
    errno = refused ? ECONNREFUSED : ETIMEDOUT;
    tcp_punch_failed(c, index, now);
    return -1;
}
/* A kept spray socket completed: either the peer's SYN crossed ours (simultaneous
 * open) or our SYN reached a live mapping. Same ownership rules as a single dial. */
static void tcp_spray_adopt(fastp2p_client *c, int index, op_socket fd, uint64_t now) {
    tunnel *t = &c->tunnels[index];
    {
        op_addr connected_peer;
        if (!op_addr_peername(fd, &connected_peer)) {
            op_addr_normalize(&connected_peer);
            blade_affinity_note(c, t->peer_id, &connected_peer, now);
        }
    }
    for (unsigned i = 0; i < t->spray_count; ++i)
        if (t->spray[i].fd == fd)
            t->spray[i].fd = -1;
    tcp_spray_close(c, t);
    tcp_array_close(c, t);
    if (t->fd >= 0 && t->fd != fd)
        op_close(t->fd);
    t->fd = fd;
    t->state = T_HANDSHAKE;
    t->deadline = now + 10 * NS;
    if (!t->server && t->listen_fd >= 0) {
        op_close(t->listen_fd);
        t->listen_fd = -1;
    }
    uint8_t id[8];
    op_put64(id, t->id);
    tframe(t, TUN_HELLO, id, sizeof(id));
    emit(c, FASTP2P_EVENT_TUNNEL, t->id, 0, "TCP punch spray socket connected (simultaneous open)");
}
static void tcp_spray_reinsert_syn_recv(fastp2p_client *c, tunnel *t,
                                        const op_socket *saved, unsigned saved_n,
                                        uint64_t now) {
    if (!saved || !saved_n)
        return;
    unsigned cap = tcp_tunnel_spray_cap(c, t);
    if (cap < saved_n)
        cap = saved_n;
    if (!t->spray) {
        t->spray = calloc(cap, sizeof(*t->spray));
        if (t->spray)
            t->spray_cap = cap;
    }
    if (!t->spray || !t->spray_cap) {
        for (unsigned i = 0; i < saved_n; ++i)
            if (saved[i] >= 0)
                op_close(saved[i]);
        return;
    }
    for (unsigned i = 0; i < saved_n; ++i) {
        if (saved[i] < 0)
            continue;
        if (t->spray_count < t->spray_cap) {
            t->spray[t->spray_count].fd = saved[i];
            t->spray[t->spray_count].born_ns = now;
            t->spray[t->spray_count].syn_recv_ext = 1;
            ++t->spray_count;
            ++t->spray_slots;
            ++c->tcp_array_used;
        } else {
            /* Evict a fresh SYN_SENT socket (0 wire packets on close) rather than
             * dropping a live SYN_RECV handshake that would emit a kernel RST. */
            int replaced = 0;
            for (unsigned k = t->spray_count; k > 0; --k) {
                unsigned idx = k - 1u;
                if (!t->spray[idx].syn_recv_ext) {
                    if (t->spray[idx].fd >= 0)
                        op_close(t->spray[idx].fd);
                    t->spray[idx].fd = saved[i];
                    t->spray[idx].born_ns = now;
                    t->spray[idx].syn_recv_ext = 1;
                    replaced = 1;
                    break;
                }
            }
            if (!replaced)
                op_close(saved[i]);
        }
    }
    if (t->spray_count && t->spray_until < now + 800 * MS)
        t->spray_until = now + 800 * MS;
}
/* Poll the held spray sockets. 1 = adopted. When a pass expires the pool is sprayed
 * again, which renews our filter entries and meets the peer's next array rotation. */
static int tcp_spray_tick(fastp2p_client *c, int index, uint64_t now) {
    tunnel *t = &c->tunnels[index];
    if (!t->spray_until)
        return 0;
    op_pollfd fds[64];
    unsigned slots[64];
    for (unsigned base = 0; t->spray && base < t->spray_count; base += 64) {
        unsigned n = 0;
        for (unsigned i = base; i < t->spray_count && i < base + 64; ++i) {
            if (t->spray[i].fd < 0)
                continue;
            fds[n].fd = t->spray[i].fd;
            fds[n].events = POLLIN | POLLOUT;
            fds[n].revents = 0;
            slots[n++] = i;
        }
        if (!n || op_poll(fds, n, 0) <= 0)
            continue;
        for (unsigned k = 0; k < n; ++k) {
            if (!fds[k].revents)
                continue;
            op_socket fd = t->spray[slots[k]].fd;
            int ready = connect_ready(fd);
            if (ready > 0) {
                tcp_spray_adopt(c, index, fd, now);
                return 1;
            }
            if (ready < 0) {
                op_close(fd);
                t->spray[slots[k]].fd = -1;
            }
        }
    }
    unsigned hold_ms = tcp_tunnel_spray_hold_ms(c, t);
    for (unsigned i = 0; t->spray && i < t->spray_count;) {
        int dead = t->spray[i].fd < 0;
        int expired = !dead && t->spray[i].born_ns && now > t->spray[i].born_ns &&
                      now - t->spray[i].born_ns >= (uint64_t)hold_ms * MS;
        if (expired && t->spray[i].fd >= 0) {
            int hs = tcp_socket_handshake_state(t->spray[i].fd);
            if (hs == 2) {
                tcp_spray_adopt(c, index, t->spray[i].fd, now);
                return 1;
            }
            if (hs == 1 && !t->spray[i].syn_recv_ext) {
                t->spray[i].syn_recv_ext = 1;
                t->spray[i].born_ns = now;
                if (t->spray_until < now + 800 * MS)
                    t->spray_until = now + 800 * MS;
                ++i;
                continue;
            }
        }
        if (dead || expired) {
            if (t->spray[i].fd >= 0)
                op_close(t->spray[i].fd);
            t->spray[i] = t->spray[--t->spray_count];
            if (t->spray_slots)
                --t->spray_slots;
            if (c->tcp_array_used)
                --c->tcp_array_used;
            continue;
        }
        ++i;
    }
    if (t->spray_plan_cursor < t->spray_plan_total)
        tcp_spray_inject_batch(c, t, now);
    if (t->spray_plan_cursor < t->spray_plan_total || (t->spray_count && now < t->spray_until))
        return 0;
    if (now < t->spray_until)
        return 0;
    op_socket saved_syn_recv[8];
    unsigned saved_n = 0;
    for (unsigned i = 0; t->spray && i < t->spray_count; ++i) {
        if (t->spray[i].fd < 0)
            continue;
        int hs = tcp_socket_handshake_state(t->spray[i].fd);
        if (hs == 2) {
            tcp_spray_adopt(c, index, t->spray[i].fd, now);
            return 1;
        }
        if (hs == 1 && !t->spray[i].syn_recv_ext && saved_n < 8u) {
            saved_syn_recv[saved_n++] = t->spray[i].fd;
            t->spray[i].fd = -1;
        }
    }
    tcp_spray_close(c, t);
    if (tcp_both_stepped(t)) {
        if (t->spray_passes < TCP_CROSS_PASSES && now + (uint64_t)hold_ms * MS < t->deadline)
            tcp_punch_cross_stepped(c, index, now);
        tcp_spray_reinsert_syn_recv(c, t, saved_syn_recv, saved_n, now);
        return 0;
    }
    if (t->peer_tcp_step != 0 && t->peer_tcp_last_port) {
        if (t->spray_passes < TCP_SPRAY_PASSES && now + (uint64_t)hold_ms * MS < t->deadline)
            tcp_punch_predict(c, index);
        tcp_spray_reinsert_syn_recv(c, t, saved_syn_recv, saved_n, now);
        return 0;
    }
    /* A pool or blade comb spray stays bounded by TCP_SPRAY_HOLD_MAX; a blind window
     * spray can be thousands of SYNs, so it gets two passes at most. */
    unsigned passes = (tcp_hashed_vs_multiseq_mode(c, t) || tcp_multiseq_vs_hashed_mode(c, t))
                          ? TCP_FAST_SYM_PASSES
                          : (t->peer_blade_count || tcp_pool_target_count(t) || tcp_peer_birthday(t))
                                ? TCP_SPRAY_PASSES
                                : 2u;
    unsigned min_next_ms = hold_ms > TCP_SPRAY_HOLD_MS ? TCP_SPRAY_HOLD_MS : hold_ms;
    if (t->spray_passes < passes && now + (uint64_t)min_next_ms * MS < t->deadline)
        tcp_punch_spray(c, index);
    tcp_spray_reinsert_syn_recv(c, t, saved_syn_recv, saved_n, now);
    return 0;
}
/* 1 when this host can actually open a socket in `family`; a host with no IPv6
 * address must never punch there, however dual-stack the peer looks. */
static int punch_family_available(const fastp2p_client *c, int family) {
    return family >= 0 && family < OP_FAM_COUNT && address_of_family(c->local_ip[family], family);
}
/* Make the tunnel's family agree with the address it is about to dial. Returns 0
 * when the tunnel is dialable, -1 when the round has to end instead. */
static int punch_realign_family(fastp2p_client *c, int index) {
    tunnel *t = &c->tunnels[index];
    int target = op_family_index(op_addr_family(&t->peer_addr));
    if (target < 0)
        return 0;
    if (!punch_family_available(c, target)) {
        /* Matching family or not, this host cannot open the socket: dialling would
         * fail every attempt with EAFNOSUPPORT and burn the whole window. */
        close_tunnel(c, index, "TCP punch target family is unavailable here");
        return -1;
    }
    if (t->family == target)
        return 0;
    if (use_punch_family(c, index, target) == 0)
        return 0;
    /* No measured mapping in that family: the source socket still has to agree with
     * the target, or every dial keeps failing on the family mismatch. */
    t->family = target;
    t->attempted_ipv6 = target == OP_FAM_V6;
    if (t->listen_fd >= 0) {
        op_close(t->listen_fd);
        t->listen_fd = -1;
    }
    if (t->fd >= 0) {
        op_close(t->fd);
        t->fd = -1;
    }
    {
        char note[160];
        snprintf(note, sizeof(note), "TCP punch source family set to %d to match the target", target);
        emit(c, FASTP2P_EVENT_TUNNEL, t->id, 0, note);
    }
    return 0;
}
static void tcp_punch_dial(fastp2p_client *c, int index, uint64_t now) {
    tunnel *t = &c->tunnels[index];
    if (!t->peer_addr.len) {
        close_tunnel(c, index, "invalid TCP punch peer address");
        return;
    }
    /* The source socket and the target must belong to one family, and this host must
     * have that family at all. Dialling a v4 target from a v6 source fails every
     * attempt with EAFNOSUPPORT and burns the whole window, so the check belongs here,
     * before the first dial, not after a failure. */
    if (punch_realign_family(c, index) < 0)
        return;
    /* A peer may publish an address that is ours (both nodes can egress the same
     * carrier NAT). Dialling it reaches our own NAT, which has no hairpin, so swap in
     * the address the gateway observed and, while that answer is still missing, skip
     * the round instead of burning the budget on ourselves. */
    {
        int index_family = t->family >= 0 ? t->family : OP_FAM_V4;
        char substitute[OP_ADDR_TEXT];
        const char *chosen = punch_peer_text(c, t->peer, t->peer_text[index_family], substitute,
                                             sizeof(substitute));
        op_addr replacement;
        /* Only an address of this tunnel's own family may replace the peer's: the
         * gateway-observed address is IPv4, and swapping it into a v6 endpoint is
         * how a v6 source ended up dialling a v4 target. */
        if (chosen && strcmp(chosen, t->peer_text[index_family]) &&
            !op_addr_from_text(&replacement, chosen, t->remote_ports[index_family]) &&
            op_family_index(op_addr_family(&replacement)) == index_family) {
            op_addr_copy(&t->peer_addr, &replacement);
            snprintf(t->peer_text[index_family], OP_ADDR_TEXT, "%s", chosen);
        }
        else if (c->ip[OP_FAM_V4][0] && !strcmp(t->peer_text[index_family], c->ip[OP_FAM_V4])) {
            /* Ask the gateway who the peer really is, then retry. */
            json_object *ask = json_object_new_object();
            op_js(ask, "peerNode", t->peer);
            ws_json(c, 7, 0, ask);
            json_object_put(ask);
            t->tcp_retry_at = now + 300 * MS;
            return;
        }
    }
    ++t->tcp_attempts;
    t->tcp_retry_at = 0;
    int peer_kind = tcp_peer_kind(t);
    /* Walk a small window around the port the peer reported, but only when it can
     * possibly be right: a stable peer has exactly one reachable port, so the walk
     * there is wasted attempts (and it would keep changing the peer's own mapping). */
    {
        int walk_family = t->family >= 0 ? t->family : OP_FAM_V4;
        uint16_t reported = t->remote_ports[walk_family];
        if (reported) {
            if (t->tcp_scan && peer_kind != TCP_PEER_STABLE && !tcp_local_stepped_vs_unpredictable(t))
                op_addr_set_port(&t->peer_addr, tcp_scan_port(reported, t->tcp_scan));
            else
                op_addr_set_port(&t->peer_addr, reported);
        }
    }
    /* A peer with one stable published port is what the source-port array is for:
     * the destination is known, it is our own external port that has to land inside
     * the set its filter admits. Only the assigned dialling role builds one: the
     * opener must keep its listener for the peer's SYN, and a round where both ends
     * dial (cone to cone) is already covered by the shared-listener path. */
    infer_peer_pba_from_size(t);
    int peer_addr_easy = t->peer_tcp_addr_only &&
                         ((t->peer_tcp_step != 0 && t->peer_tcp_last_port != 0) ||
                          (t->peer_tcp_pba_hi > t->peer_tcp_pba_lo));
    int peer_compact_pba = (t->peer_tcp_pba_hi > t->peer_tcp_pba_lo) &&
                           (t->peer_tcp_pba_hi - t->peer_tcp_pba_lo + 1u) <= 256u;
    if ((peer_kind == TCP_PEER_STABLE || peer_addr_easy || peer_compact_pba) &&
        t->punch_role == TCP_PUNCH_DIALER && t->tcp_v2 &&
        !t->lan && !t->relay_wait && tcp_array_config_width() > 1) {
        if (peer_addr_easy && peer_kind != TCP_PEER_STABLE && t->peer_tcp_step != 0) {
            int pred = (int)t->peer_tcp_last_port + t->peer_tcp_step +
                       (int)tcp_peer_drift_shift(t, now) * (t->peer_tcp_step > 0 ? 1 : -1);
            if (pred >= 1 && pred <= 65535) {
                int fam = t->family >= 0 && t->family < OP_FAM_COUNT ? t->family : OP_FAM_V4;
                t->remote_ports[fam] = (uint16_t)pred;
                op_addr_set_port(&t->peer_addr, (uint16_t)pred);
            }
        }
        if (t->fd >= 0) {
            op_close(t->fd);
            t->fd = -1;
        }
        if (t->listen_fd >= 0) {
            op_close(t->listen_fd);
            t->listen_fd = -1;
        }
        int single_ip_dep = !t->pool_blade_count && !peer_is_local(&t->peer_addr) &&
                            (c->tcp_nat.family[OP_FAM_V4].type == FP_NAT_DEPENDENT ||
                             t->pool_addr_count == 1);
        if ((peer_compact_pba || t->pool_blade_count > 0 || single_ip_dep) && !t->array_width) {
            unsigned ceiling = tcp_array_config_width();
            unsigned own_cap = tcp_tunnel_spray_cap(c, t);
            if (own_cap < ceiling)
                ceiling = own_cap;
            unsigned start_w = peer_compact_pba && !peer_is_local(&t->peer_addr)
                                   ? TCP_PUNCH_ARRAY_LIMIT
                               : single_ip_dep
                                   ? TCP_BIRTHDAY_DIALER_START
                                   : TCP_BLADE_DIALER_START;
            t->array_width = ceiling < start_w ? ceiling : start_w;
        }
        if (tcp_array_open(c, t, now) == 0) {
            t->tcp_attempt_deadline = t->array_until;
            return;
        }
    }
    if (t->tcp_attempts == 1) {
        const char *strategy = peer_kind == TCP_PEER_STABLE
                                   ? "single reported port (peer mapping stable)"
                               : peer_kind == TCP_PEER_MOVES
                                   ? (t->peer_tcp_step
                                          ? "predicted window from the peer's measured step"
                                      : tcp_peer_unpredictable(t) && t->peer_tcp_last_port
                                          ? "spraying ahead of the peer's last observed port"
                                          : "random port windows (peer mapping moves per destination)")
                                   : "walk around the reported port (peer mapping unknown)";
        char note[160];
        snprintf(note, sizeof(note), "TCP punch strategy: %s", strategy);
        emit(c, FASTP2P_EVENT_TUNNEL, t->id, 0, note);
    }
    /* A refused dial returns at once, but a silently dropped one would spend the
     * whole window on a single attempt. Bound it so the retry budget survives. */
    unsigned attempt_ms = tcp_local_stepped_vs_unpredictable(t) ? TCP_PUNCH_STEPPED_ATTEMPT_MS
                                                                : TCP_PUNCH_ATTEMPT_MS;
    t->tcp_attempt_deadline = now + attempt_ms * MS;
    /* The v1 punch has no initiator role to answer with: both ends keep their
     * listener and both dial, so the port must not be taken away from them. */
    if (!t->tcp_v2) {
        /* Historical scheme, unchanged. */
    } else if (!t->initiator && peer_is_local(&t->peer_addr) &&
               !(t->lan && t->lan_cross_subnet && t->lan_rev_dial)) {
        /* The v2 punch does have one. A peer on the same host or LAN is reached by
         * dialling our listener, so the responder parks there and lets the
         * initiator's connection arrive instead of fighting it for the port.
         * Across different private subnets (e.g. responder behind an inner router),
         * park briefly for a forward dial first, then also dial out from an
         * ephemeral port while keeping our listener open. */
        if (t->fd >= 0) {
            op_close(t->fd);
            t->fd = -1;
        }
        if (t->listen_fd < 0 && tcp_punch_listen(c, index)) {
            close_tunnel(c, index, "TCP punch listener failed");
            return;
        }
        if (t->lan && t->lan_cross_subnet && !t->lan_rev_dial) {
            t->lan_rev_dial = 1;
            t->tcp_retry_at = now + 80 * MS;
            return;
        }
        t->tcp_attempts = TCP_PUNCH_ATTEMPTS_RESPONDER;
        t->tcp_retry_at = 0;
        return;
    }
    /* Everything else dials, and on v2 the dial has to own the port: a carrier NAT
     * only admits the answer while a mapping is alive, and nothing stays mapped for
     * a port this process is not sending from. The listener and any earlier attempt
     * socket are closed for that, which is also why the "unknown" bind failures
     * disappeared once the port was released here. */
    int keep_lan_listener = (t->lan && t->lan_cross_subnet);
    if (keep_lan_listener && t->listen_fd < 0)
        (void)tcp_punch_listen_try(c, index, 0);
    if (t->tcp_v2 && !keep_lan_listener && t->listen_fd >= 0) {
        op_close(t->listen_fd);
        t->listen_fd = -1;
    }
    if (t->tcp_v2 && t->fd >= 0) {
        op_close(t->fd);
        t->fd = -1;
    }
    t->fd_syn_recv_ext = 0;
    uint16_t dial_port = keep_lan_listener ? 0 : tcp_punch_dial_local_port(t);
    int dial_family = t->family >= 0 ? t->family : OP_FAM_V4;
    t->fd = socket_bound(0, tunnel_source_text(c, t, dial_family), dial_port, 1);
    /* Name the address actually dialled: the old wording claimed "the mapped
     * source port" even on a LAN punch, which made a failed direct attempt
     * impossible to tell apart from a NAT problem. */
    char target[OP_ADDR_TEXT] = "?", local[OP_ADDR_TEXT] = "?";
    op_addr shown = t->peer_addr; /* a copy: the tunnel's own address must not change */
    op_addr_text(&shown, target, sizeof(target));
    int family_index = t->family >= 0 ? t->family : OP_FAM_V4;
    if (addr_text_set(c->local_ip[family_index]))
        snprintf(local, sizeof(local), "%s", c->local_ip[family_index]);
    unsigned shown_local = dial_port ? (unsigned)dial_port
                                     : (t->fd >= 0 ? (unsigned)socket_port(t->fd) : (unsigned)t->local_port);
    char message[192];
    /* Name the port dialled and the port this side advertises: with a cone mapping
     * the peer can only reach us at the advertised port, so the two have to be the
     * mapping and the local port of the very same socket. */
    snprintf(message, sizeof(message),
             "TCP punch connect attempt %u to %s:%u from %s:%u adv=%u%s", t->tcp_attempts,
             target, (unsigned)op_addr_port(&shown), local, shown_local,
             (unsigned)t->mapped_port, t->lan ? " (LAN)" : "");
    /* Same throttle as the failure line: a stuck round must not bury the log. */
    if (t->tcp_attempts <= 3 || t->tcp_attempts % 10 == 0)
        emit(c, FASTP2P_EVENT_TUNNEL, t->id, 0, message);
    if (t->fd < 0 || (op_connect(t->fd, &t->peer_addr.u.sa, t->peer_addr.len) && errno != EINPROGRESS)) {
        /* Record why the dial did not even start: refused, unreachable and a full
         * queue look identical in the retry log otherwise. */
        char note[128];
        int saved = errno;
        snprintf(note, sizeof(note), "TCP punch dial to %s failed: %s", target,
                 saved ? strerror(saved) : "socket unavailable");
        emit(c, FASTP2P_EVENT_TUNNEL, t->id, 0, note);
        if (dial_port && (saved == EADDRNOTAVAIL || saved == EADDRINUSE || saved == EACCES)) {
            punch_port_forget(c, t->peer);
            t->local_port = 0;
        }
        errno = saved;
        tcp_punch_failed(c, index, now);
    }
}
static int tcp_mapping_moves(unsigned mapping) {
    return mapping == FP_TCP_MAP_INCREMENT || mapping == FP_TCP_MAP_DECREMENT;
}
static void tcp_candidate_connected(tunnel *t, op_socket fd, uint64_t now) {
    close_tcp_candidates(t);
    op_close(t->listen_fd);
    t->listen_fd = -1;
t->fd = fd;
    t->state = T_HANDSHAKE;
    t->deadline = now + 10 * NS;
    if (!t->server) {
        uint8_t id[8];
        op_put64(id, t->id);
        tframe(t, 2, id, 8);
    }
}
static int tcp_predict_add_candidate(fastp2p_client *c, tunnel *t, uint16_t port) {
    op_socket fd = socket_bound(0, source_text(c, OP_FAM_V4), t->local_port, 1);
    if (fd < 0)
        return -1;
    op_addr candidate = t->peer_addr;
    op_addr_set_port(&candidate, port);
    if (op_connect(fd, &candidate.u.sa, candidate.len) && errno != EINPROGRESS) {
        op_close(fd);
        return 0;
    }
    unsigned slot = t->tcp_candidate_count++;
    t->tcp_candidates[slot] = fd;
    t->tcp_candidate_ports[slot] = port;
    return 1;
}
static int tcp_send_prediction_ready(fastp2p_client *c, const tunnel *t) {
    json_object *j = json_object_new_object();
    op_ju(j, "id", t->id);
    op_ju(j, "tcpPredictReady", 1);
    int rv = push(c, t->peer, PUSH_READY, j);
    json_object_put(j);
    return rv;
}
static void tcp_predict_open(fastp2p_client *c, tunnel *t, uint64_t now) {
    /* The peer measured its own allocator's step; its mapping towards us is the
     * next allocations in that sequence. */
    int direction = t->peer_tcp_step ? t->peer_tcp_step
                                     : t->peer_tcp_mapping == FP_TCP_MAP_INCREMENT ? 1 : -1;
    /* Some destination-dependent NATs still reuse the observed port for a
     * particular peer. Open that tuple alongside the predicted ones. */
    for (int i = 0; i <= TCP_PREDICT_PORTS; ++i) {
        int port = i ? t->peer_tcp_last_port + direction * i : t->remote_port;
        if (port <= 0 || port > 65535)
            break;
        if (i && port == t->remote_port)
            continue;
        if (tcp_predict_add_candidate(c, t, (uint16_t)port) < 0)
            break;
    }
    if (!t->tcp_candidate_count) {
        t->tcp_predict_wait = now;
        return;
    }
    /* Keep the SYN-SENT sockets for simultaneous open. The existing listener
     * also covers candidates whose connection attempt has already ended. */
    tcp_send_prediction_ready(c, t);
    t->tcp_predict_until = now + 4 * NS;
    emit(c, FASTP2P_EVENT_TUNNEL, t->id, 0, "TCP NAT prediction opened a bounded port window");
}
static void tcp_predict_pair(fastp2p_client *c, tunnel *t, uint64_t now) {
    if (!t->tcp_predict_ready_sent) {
        if (tcp_send_prediction_ready(c, t)) {
            t->tcp_predict_wait = now;
            return;
        }
        t->tcp_predict_ready_sent = 1;
    }
    if (!t->tcp_predict_ready)
        return;
    /* A second destination could consume our next translated port. Each
     * side therefore sends a SYN to exactly one peer endpoint per round. */
    uint16_t port = tcp_predict_next_port(t->peer_tcp_mapping, t->peer_tcp_last_port, t->peer_tcp_step);
    if (tcp_predict_add_candidate(c, t, port) <= 0) {
        t->tcp_predict_wait = now;
        return;
    }
    t->tcp_predict_until = now + 4 * NS;
    emit(c, FASTP2P_EVENT_TUNNEL, t->id, 0, "TCP NAT prediction dialing a single endpoint for simultaneous open");
}
static void tcp_predict_tick(fastp2p_client *c, int index, uint64_t now) {
    tunnel *t = &c->tunnels[index];
    if (!t->tcp_candidate_count && t->tcp_peer_ip_verified && now < t->tcp_predict_wait) {
        if (t->tcp_predict_role == TCP_PREDICT_OPEN)
            tcp_predict_open(c, t, now);
        else if (t->tcp_predict_role == TCP_PREDICT_PAIR)
            tcp_predict_pair(c, t, now);
    }
    if (t->tcp_candidate_count) {
        for (unsigned i = 0; i < t->tcp_candidate_count; ++i) {
            op_socket fd = t->tcp_candidates[i];
            if (fd < 0)
                continue;
            int ready = connect_ready(fd);
            if (ready)
                t->tcp_candidates[i] = -1;
            if (ready > 0) {
                tcp_candidate_connected(t, fd, now);
                return;
            }
            if (ready < 0)
                op_close(fd);
        }
        return;
    }
    if (t->tcp_predict_role == TCP_PREDICT_DIAL && t->tcp_predict_ready) {
        t->tcp_predict_role = TCP_PREDICT_NONE;
        t->tcp_predict_until = now + 4 * NS;
        emit(c, FASTP2P_EVENT_TUNNEL, t->id, 0, "TCP NAT prediction peer ready; dialing from sampled port");
        tcp_punch_dial(c, index, now);
        return;
    }
    if (now >= t->tcp_predict_wait) {
        t->tcp_predict_role = TCP_PREDICT_NONE;
        tcp_punch_dial(c, index, now);
    }
}
/* The peer's own TCP mapping observation decides whether the port it published
 * can be dialled at all, so name it next to the punch it explains: a
 * destination-dependent mapping means that port belongs to another destination. */
static void report_peer_tcp_mapping(fastp2p_client *c, tunnel *t, json_object *j) {
    if (t->transport != FASTP2P_TRANSPORT_TCP)
        return;
    unsigned nat = (unsigned)op_integer(j, "tcpNatType");
    if (nat == FP_NAT_DEPENDENT)
        t->peer_tcp_dependent = 1;
    char note[160];
    /* The step and the port it was measured from are the whole answer to "can this
     * carrier's TCP allocator be predicted": a steady step lets the cone side dial
     * last_port + step*k exactly, a zero step means the mapping is random and TCP can
     * only be a lottery. Without these numbers the log only said "movement 0". */
    snprintf(note, sizeof(note), "peer TCP mapping: %s, movement %u (step %d, last port %u)",
             nat == FP_NAT_STABLE ? "stable"
                                  : nat == FP_NAT_DEPENDENT ? "destination-dependent" : "unknown",
             t->peer_tcp_mapping, t->peer_tcp_step, (unsigned)t->peer_tcp_last_port);
    emit(c, FASTP2P_EVENT_TUNNEL, t->id, 0, note);
    if (t->peer_blade_count > 0) {
        char first[OP_ADDR_TEXT] = "";
        op_addr_text(&t->peer_blades[0].addr, first, sizeof(first));
        char bnote[192];
        snprintf(bnote, sizeof(bnote),
                 "peer TCP blade pool: %u blades (first %s:%u rate %u/s)",
                 t->peer_blade_count, first, (unsigned)t->peer_blades[0].port,
                 (unsigned)t->peer_blades[0].rate);
        emit(c, FASTP2P_EVENT_TUNNEL, t->id, 0, bnote);
    }
}
static void start_underlay(fastp2p_client *c, int index) {
    tunnel *t = &c->tunnels[index];
    if (!t->peer_addr.len) {
        close_tunnel(c, index, "invalid peer address");
        return;
    }
    /* Which side dials, which listens, and to whom: a punch that completed but never
     * opened the underlay used to look exactly like a punch that never happened. */
    {
        char note[200], where[OP_ADDR_TEXT + 8];
        op_addr_text(&t->peer_addr, where, sizeof(where));
        snprintf(note, sizeof(note), "underlay %s: peer=%s:%u transport=%s v2=%d server=%d",
                 t->server ? "listen" : "dial", where, (unsigned)op_addr_port(&t->peer_addr),
                 t->transport == FASTP2P_TRANSPORT_QUIC ? "quic" : "tcp", t->tcp_v2, t->server);
        emit(c, FASTP2P_EVENT_TUNNEL, t->id, 0, note);
    }
    t->deadline = mono() + 10 * NS;
    if (t->tcp_v2) {
        /* Both dial first. The initiator then listens while its peer keeps
         * retrying. Protocol client/server and session ownership never change
         * merely because the successful socket was accepted instead of dialed. */
        uint64_t now = mono();
        /* Long enough for the port walk to cover its window: a refused dial costs
         * a few milliseconds, so the budget is spent on breadth, not on waiting. */
        int fast_lan_xsub = t->lan && t->lan_cross_subnet &&
                            fastp2p_env_enabled("FASTP2P_LAN_FAST_FAIL", 1);
        t->deadline = now + (t->lan
                                 ? (t->lan_cross_subnet ? (fast_lan_xsub ? 350 * MS : 1500 * MS)
                                                        : 3 * NS)
                                 : 30 * NS);
        if (!t->lan && t->initiator && t->same_cgn_pool && t->peer_cgn_wan_port &&
            t->peer_cgn_wan_ip[0] && t->cgn_sidecar_fd < 0 && !t->cgn_sidecar_due_at &&
            fastp2p_env_enabled("FASTP2P_CGN_SIDECAR", 1)) {
            /* Hard Invariant 2: defer 100.64.0.0/10 sidecar dial by 50 ms after port
             * sampling and initial public TCP probe burst so step/+1 NATs never shift. */
            t->cgn_sidecar_due_at = now + 50 * MS;
        }
        uint16_t direct_port = t->tcp_direct_port;
        /* The dial happens once per tunnel; the responder keeps the port so the
         * shared listener can still adopt the initiator's connection while the
         * punch is running (tick_accept matches on it). */
        if (t->initiator)
            t->tcp_direct_port = 0;
        if (t->initiator && direct_port &&
            (!t->peer_tcp_dependent || t->lan || peer_is_local(&t->peer_addr))) {
            op_addr endpoint = t->peer_addr;
            op_addr_set_port(&endpoint, direct_port);
            int family = op_family_index(op_addr_family(&endpoint));
            t->fd = socket_bound(0, tunnel_source_text(c, t, family), 0, BIND_DEFAULT);
            if (t->fd >= 0) {
                if (!op_connect(t->fd, &endpoint.u.sa, endpoint.len) || errno == EINPROGRESS) {
                    t->state = T_TCP_DIRECT_CONNECT;
                    t->tcp_attempt_deadline =
                        now + (t->lan && t->lan_cross_subnet
                                   ? (fast_lan_xsub ? 180 * MS : 250 * MS)
                                   : TCP_DIRECT_WAIT);
                    return;
                }
                op_close(t->fd);
                t->fd = -1;
            }
        }
        t->state = T_TCP_CONNECT;
        infer_peer_pba_from_size(t);
        /* Who opens the window and who keeps dialling: a cone mapping has one
         * reachable port, the other side cannot be dialled at all. The gateway
         * overrides this when it can see both endpoints. */
        t->punch_role = punch_role_decide(c, t);
        {
            char note[128];
            snprintf(note, sizeof(note), "TCP punch role: %s",
                     t->punch_role == TCP_PUNCH_OPENER ? "opener (spray and listen)"
                     : t->punch_role == TCP_PUNCH_DIALER ? "dialer (fixed port, keep dialling)"
                                                        : "symmetric (both dial)");
            emit(c, FASTP2P_EVENT_TUNNEL, t->id, 0, note);
        }
        if (tcp_both_stepped(t)) {
            tcp_punch_cross_stepped(c, index, now);
            if (tcp_punch_listen_try(c, index, 0) == 0)
                emit(c, FASTP2P_EVENT_TUNNEL, t->id, 0,
                     "TCP cross-stepped window launched and parked listening");
            else
                emit(c, FASTP2P_EVENT_TUNNEL, t->id, 0,
                     "TCP cross-stepped window launched (fallback listener unavailable)");
            t->tcp_retry_at = 0;
            t->deadline = now + 30 * NS;
            return;
        }
        if (t->family == OP_FAM_V4) {
            if (t->tcp_mapping == FP_TCP_MAP_STABLE && tcp_mapping_moves(t->peer_tcp_mapping))
                t->tcp_predict_role = TCP_PREDICT_OPEN;
            else if (tcp_mapping_moves(t->tcp_mapping) && t->peer_tcp_mapping == FP_TCP_MAP_STABLE)
                t->tcp_predict_role = TCP_PREDICT_DIAL;
            else if (t->peer_tcp_pair &&
                     tcp_predict_next_port(t->tcp_mapping, t->tcp_last_port, t->tcp_step) &&
                     tcp_predict_next_port(t->peer_tcp_mapping, t->peer_tcp_last_port, t->peer_tcp_step))
                t->tcp_predict_role = TCP_PREDICT_PAIR;
        }
        if (t->tcp_predict_role) {
            t->tcp_predict_wait = now + (t->tcp_predict_role == TCP_PREDICT_OPEN ? 1 : 2) * NS;
            if (t->tcp_predict_role != TCP_PREDICT_DIAL) {
                /* Verify the destination IPv4 independently of peer input. */
                json_object *j = json_object_new_object();
                op_js(j, "peerNode", t->peer);
                ws_json(c, 7, 0, j);
                json_object_put(j);
            }
            return;
        }
        if (t->punch_role == TCP_PUNCH_OPENER &&
            (t->peer_blade_count > 0 || tcp_peer_birthday(t) ||
             (t->peer_tcp_step != 0 && t->peer_tcp_last_port != 0)) &&
            !t->lan && !peer_is_local(&t->peer_addr)) {
            int mine_stable_or_eim =
                t->family == OP_FAM_V4 && t->local_port >= 1024u &&
                (c->tcp_nat.family[OP_FAM_V4].type == FP_NAT_STABLE ||
                 t->tcp_mapping == FP_TCP_MAP_STABLE ||
                 (punch_port_worth_keeping(t->mapped_port, t->local_port) &&
                  c->tcp_nat.family[OP_FAM_V4].type != FP_NAT_DEPENDENT));
            if (mine_stable_or_eim) {
                /* Open an Address-Restricted / Split-EIM opener's outbound filter toward
                 * the peer IP immediately with 2 low-TTL SYNs (even/odd port parity covers
                 * both ECMP cards, and closing SYN_SENT emits no packet on the wire), so
                 * the dialer's very first source-port array burst reaches t->listen_fd! */
                uint16_t base_rp = op_addr_port(&t->peer_addr);
                if (!base_rp)
                    base_rp = 40000u;
                for (unsigned p_idx = 0; p_idx < 2u; ++p_idx) {
                    int open_ttl = tcp_punch_open_ttl_safe(c, t, p_idx);
                    op_addr ptarget = t->peer_addr;
                    uint16_t rp = (uint16_t)(base_rp ^ p_idx);
                    if (rp < 1024u)
                        rp = (uint16_t)(1024u + p_idx);
                    op_addr_set_port(&ptarget, rp);
                    op_socket pfd = socket_bound(0, source_text(c, OP_FAM_V4), t->local_port, 1);
                    if (pfd >= 0) {
                        if (open_ttl > 0)
                            (void)op_set_ip_ttl(pfd, open_ttl);
                        (void)op_connect(pfd, &ptarget.u.sa, ptarget.len);
                        op_close(pfd);
                    }
                }
            }
            t->spray_deferred = 1;
            t->tcp_retry_at = now + TCP_BLADE_OPENER_DEFER_MS * MS;
            emit(c, FASTP2P_EVENT_TUNNEL, t->id, 0,
                 t->peer_blade_count > 0
                     ? "TCP punch strategy: paced strided held-SYN blade comb (deferring 150 ms for dialer burst)"
                     : t->peer_tcp_step != 0
                           ? "TCP punch strategy: predicted window from the peer's measured step (deferring 150 ms for dialer burst)"
                           : "TCP punch strategy: paced birthday held-SYN spray (deferring 150 ms for dialer burst)");
            return;
        }
        if (t->punch_role == TCP_PUNCH_AUTO &&
            (t->peer_tcp_dependent || t->peer_tcp_mapping == FP_TCP_MAP_UNPREDICTABLE) &&
            (t->peer_blade_count > 0 || tcp_peer_birthday(t)) &&
            !t->lan && !peer_is_local(&t->peer_addr)) {
            t->spray_deferred = 0;
            t->tcp_retry_at = 0;
            tcp_punch_spray(c, index);
            int listened = tcp_punch_listen_try(c, index, 0) == 0;
            if (listened || t->spray_count > 0) {
                t->deadline = now + 30 * NS;
                emit(c, FASTP2P_EVENT_TUNNEL, t->id, 0,
                     t->peer_blade_count > 0
                         ? (listened ? "TCP symmetric blade comb launched immediately and parked listening"
                                     : "TCP symmetric blade comb launched immediately (listener unavailable)")
                         : (listened ? "TCP symmetric birthday spray launched immediately and parked listening"
                                     : "TCP symmetric birthday spray launched immediately (listener unavailable)"));
            } else {
                close_tunnel(c, index, "TCP punch listener failed");
            }
            return;
        }
        if (t->punch_role == TCP_PUNCH_AUTO &&
            t->peer_tcp_step != 0 && t->peer_tcp_last_port != 0 &&
            !t->peer_blade_count && !t->lan && !peer_is_local(&t->peer_addr)) {
            t->spray_deferred = 0;
            t->tcp_retry_at = 0;
            tcp_punch_predict(c, index);
            int listened = tcp_punch_listen_try(c, index, 0) == 0;
            if (listened || t->spray_count > 0) {
                t->deadline = now + 30 * NS;
                emit(c, FASTP2P_EVENT_TUNNEL, t->id, 0,
                     listened ? "TCP symmetric predicted spray launched immediately and parked listening"
                              : "TCP symmetric predicted spray launched immediately (listener unavailable)");
            } else {
                close_tunnel(c, index, "TCP punch listener failed");
            }
            return;
        }
        tcp_punch_dial(c, index, now);
        return;
    }
    if (t->transport == FASTP2P_TRANSPORT_QUIC) {
        if (!t->server && !t->notified) {
            t->state = T_UNDERLAY;
            return;
        }
        t->quic = opq_new(t->fd, &t->peer_addr.u.sa, t->peer_addr.len, t->server, c->tls_host);
        if (!t->quic) {
            close_tunnel(c, index, "QUIC initialization failed");
            return;
        }
        t->state = T_QUIC;
        if (t->server)
            push(c, t->peer, 8, NULL);
        else {
            uint8_t id[8];
            op_put64(id, t->id);
            tframe(t, 2, id, 8);
        }
        return;
    }
    if (strcmp(t->mode, "tcppunch")) {
        if (t->server) {
            t->state = T_DIRECT;
            push(c, t->peer, 8, NULL);
            return;
        }
        if (!t->notified) {
            t->state = T_UNDERLAY;
            return;
        }
    }
    if (!strcmp(t->mode, "tcppunch") && tcp_punch_listen(c, index)) return;
    {
        int ufam = t->family >= 0 ? t->family : OP_FAM_V4;
        t->fd = socket_bound(0, tunnel_source_text(c, t, ufam),
                             !strcmp(t->mode, "tcppunch") ? t->local_port : 0, 1);
    }
    if (t->fd < 0 ||
        (op_connect(t->fd, &t->peer_addr.u.sa, t->peer_addr.len) && errno != EINPROGRESS)) {
        if (t->listen_fd < 0) {
            close_tunnel(c, index, "TCP peer connection failed");
            return;
        }
        if (t->fd >= 0)
            op_close(t->fd);
        t->fd = -1;
    }
    t->state = T_TCP_CONNECT;
}
static void session_ready(fastp2p_client *c, int index) {
    for (int ai = 0; ai < NA; ++ai)
        if (c->apps[ai].used && c->apps[ai].tunnel_index == index) {
            c->apps[ai].fail_rounds = 0;
        }
    tunnel *t = &c->tunnels[index];
    if (!tunnel_ready(t))
        return;
    int relayed = t->relay_wait;
    for (int i = 0; i < NA; ++i) {
        app *a = &c->apps[i];
        if (a->used && a->local && tunnel_matches_rule(t, a)) {
            if (a->synced && a->tunnel_index >= 0 && tunnel_ready(&c->tunnels[a->tunnel_index]))
                continue; /* Keep existing overlays on their authenticated session. */
            a->tunnel_index = index;
            a->synced = 1;
            a->link_deadline = 0;
            a->ready_at = mono() + 100 * MS;
            a->relay_requested = 0;
            a->relay_empty_streak = 0;
            a->relay_cooldown_until = 0;
            a->sdwan_tcp_fallback = 0;
            /* The link works, so the next failure starts a fresh minute rather
             * than inheriting the pause of an older streak. */
            a->punch_since = 0;
            /* attempts is deliberately not reset here: a tunnel that completes
             * the key exchange and then dies must not restart the direct-punch
             * ladder, or a pair that cannot punch never reaches the relay. */
            const char *message = a->sdwan
                ? (relayed ? "SD-WAN peer attached to relay" : "SD-WAN peer attached to direct tunnel")
                : (relayed ? "forward attached to relay" : "forward attached to tunnel");
            emit(c, FASTP2P_EVENT_FORWARD, a->id, 0, message);
        }
    }
}
static void bind_pending_key(fastp2p_client *c, int index) {
    tunnel *t = &c->tunnels[index];
    if (t->keyed || t->session_owner)
        return;
    pending_key *best = NULL;
    for (int i = 0; i < NPK; ++i) {
        pending_key *k = &c->keys[i];
        if (!k->used || k->peer_id != t->peer_id || k->transport != t->transport ||
            k->relay[0] || k->tunnel_id != t->id || k->deadline <= mono())
            continue;
        best = k;
        break;
    }
    if (!best)
        return;
    pending_key *k = best;
    t->session = k->session;
    memcpy(t->secret, k->secret, sizeof(t->secret));
    if (fp_crypto_init(&t->crypto, t->secret, t->session, t->peer_id, c->node_id, 0)) {
        close_tunnel(c, index, "session key derivation failed");
        return;
    }
    t->keyed = t->key_acked = 1;
    OPENSSL_cleanse(k->secret, sizeof(k->secret));
    memset(k, 0, sizeof(*k));
    push_session_ack(c, t->peer, t->session, t->id);
    session_ready(c, index);
}
static void relay_join(fastp2p_client *c, int index) {
    tunnel *t = &c->tunnels[index];
    uint8_t frame[32];
    op_put64(frame, t->session);
    op_put64(frame + 8, op_node_id(t->relay_peer));
    fp_join_proof(c->token, t->session, op_node_id(t->relay_peer), frame + 16);
    tframe(t, TUN_RELAY_JOIN, frame, sizeof(frame));
}
static uint64_t app_retry_delay(unsigned rounds) {
    uint64_t delay = 1 * NS;
    for (unsigned i = 1; i < rounds && delay < 15 * NS; ++i)
        delay *= 2;
    return delay > 15 * NS ? 15 * NS : delay;
}
static int app_tunnel(fastp2p_client *c, app *a, const char *peer, int transport) {
    int ti = new_tunnel(c, peer, random_id(), transport, 1);
    if (ti < 0)
        return -1;
    tunnel *t = &c->tunnels[ti];
    t->skip_udp_direct = a->udp_direct_tried;
    t->udp_reverse6_retry = a->udp_reverse6_retry;

    /* A retry must not reset AEAD counters under a previously used key. */
    a->session = t->session;
    memcpy(a->secret, t->secret, FP_SESSION_SECRET);
    a->has_session = 1;
    a->tunnel_index = ti;
    a->link_deadline = 0; /* Underlay states have their own deadlines. */
    a->synced = 0;
    t->keyed = 1;
    t->session_owner = 1;
    return ti;
}
static int relay_tunnel(fastp2p_client *c, app *a, const char *relay, const char *peer, int owner) {
    int ti = new_tunnel(c, relay, random_id(), a->transport, 1);
    if (ti < 0)
        return -1;
    tunnel *t = &c->tunnels[ti];
    fp_crypto_clear(&t->crypto);
    t->session = a->session;
    memcpy(t->secret, a->secret, FP_SESSION_SECRET);
    t->has_secret = 1;
    t->session_owner = owner;
    copy_string(t->relay_peer, sizeof(t->relay_peer), peer);
    uint64_t initiator = owner ? c->node_id : op_node_id(peer);
    uint64_t responder = owner ? op_node_id(peer) : c->node_id;
    if (fp_crypto_init(&t->crypto, t->secret, t->session, initiator, responder, owner)) {
        close_tunnel(c, ti, "session key derivation failed");
        return -1;
    }
    t->keyed = 1;
    t->relay_wait = 1;
    return ti;
}
static void start_punch(fastp2p_client *c, int ti) {
    c->tunnels[ti].inbound_logged = 0;
    tunnel *t = &c->tunnels[ti];
    strcpy(t->mode, t->transport == FASTP2P_TRANSPORT_TCP ? "tcppunch" : "udppunch");
    t->tcp_v2 = t->transport == FASTP2P_TRANSPORT_TCP;
    t->tcp_punch_immediate = t->tcp_v2;
    json_object *j = json_object_new_object();
    op_js(j, "peerNode", t->peer);
    ws_json(c, 7, 0, j);
    json_object_put(j);
    if (start_probe(c, ti))
        close_tunnel(c, ti, "NAT probe could not start");
}
/* The initiating peer delivered the session secret.  For a direct tunnel the
 * secret is bound to the tunnel it punched; for a relayed link we punch the
 * relay ourselves and join the session there. */
static void session_receive(fastp2p_client *c, uint64_t peer_id, const char *peer, uint64_t session,
                            const uint8_t *secret, const char *relay, int transport,
                            uint64_t tunnel_id) {
    int direct = -1;
    if (!relay || !*relay) {
        direct = tunnel_id ? tunnel_by_id(c, tunnel_id) : -1;
        if (direct < 0)
            return; /* An expired attempt must not replace a live session. */
        tunnel *t = &c->tunnels[direct];
        if (t->peer_id != peer_id || t->transport != transport || t->session_owner ||
            t->relay_wait || t->relay_link >= 0)
            return;
        if (t->keyed) {
            if (t->session == session && fp_equal(t->secret, secret, FP_SESSION_SECRET))
                push_session_ack(c, peer, session, tunnel_id);
            return; /* Duplicate delivery must not reset sequence numbers. */
        }
    } else {
        for (int i = 0; i < NT; ++i) {
            tunnel *t = &c->tunnels[i];
            if (t->state && t->relay_wait && !t->session_owner && t->session == session &&
                t->transport == transport && !strcmp(t->peer, relay) &&
                !strcmp(t->relay_peer, peer)) {
                if (t->relay_ready && fp_equal(t->secret, secret, FP_SESSION_SECRET))
                    push_session_ack(c, peer, session, 0);
                return;
            }
        }
    }
    /* Expired entries belong to attempts that no longer exist. Reclaim them
     * before looking for a slot, or a long-lived node slowly fills the table
     * and new sessions are refused. */
    for (int i = 0; i < NPK; ++i)
        if (c->keys[i].used && c->keys[i].deadline <= mono()) {
            OPENSSL_cleanse(c->keys[i].secret, sizeof(c->keys[i].secret));
            memset(&c->keys[i], 0, sizeof(c->keys[i]));
        }
    int slot = -1;
    for (int i = 0; i < NPK; ++i)
        if (c->keys[i].used && c->keys[i].tunnel_id == tunnel_id &&
            c->keys[i].transport == transport && c->keys[i].peer_id == peer_id &&
            !strcmp(c->keys[i].relay, relay ? relay : "")) {
            slot = i;
            break;
        }
    if (slot < 0)
        for (int i = 0; i < NPK; ++i)
            if (!c->keys[i].used) {
                slot = i;
                break;
            }
    if (slot < 0) {
        emit(c, FASTP2P_EVENT_ERROR, 0, FASTP2P_ELIMIT, "too many pending sessions");
        return;
    }
    pending_key *k = &c->keys[slot];
    if (k->used && (k->session != session || !fp_equal(k->secret, secret, FP_SESSION_SECRET)))
        return; /* One immutable key per connection, including before HELLO. */
    memset(k, 0, sizeof(*k));
    k->used = 1;
    k->session = session;
    k->peer_id = peer_id;
    k->transport = transport;
    k->tunnel_id = tunnel_id;
    k->deadline = mono() + 30 * NS;
    memcpy(k->secret, secret, FP_SESSION_SECRET);
    if (relay && *relay) {
        if (!valid_node(relay)) {
            memset(k, 0, sizeof(*k));
            return;
        }
        copy_string(k->relay, sizeof(k->relay), relay);
        app probe = {0};
        probe.transport = transport;
        probe.session = session;
        memcpy(probe.secret, secret, FP_SESSION_SECRET);
        probe.has_session = 1;
        strcpy(probe.peer, peer);
        int ti = relay_tunnel(c, &probe, relay, peer, 0);
        if (ti < 0)
            memset(k, 0, sizeof(*k));
        else
            start_punch(c, ti);
        OPENSSL_cleanse(k->secret, sizeof(k->secret));
        memset(k, 0, sizeof(*k));
        return;
    }
    if (c->tunnels[direct].state == T_ACTIVE)
        bind_pending_key(c, direct);
}
static void tunnel_active(fastp2p_client *c, int index) {
    tunnel *t = &c->tunnels[index];
    t->state = T_ACTIVE;
    t->last_rx = t->last_hb = t->active_at = mono();
    /* A tunnel that becomes active again is in use: forget any pending release. */
    t->detached_at = t->release_sent = 0;
    t->released = 0;
    /* Never cleared: active_at is reset once the link proves stable, and the
     * idle refresh needs the tunnel's real age. */
    t->active_since = mono();
    t->last_session_push = mono();
    if (t->listen_fd >= 0)
        op_close(t->listen_fd);
    if (t->alternate_fd >= 0)
        op_close(t->alternate_fd);
    t->listen_fd = t->alternate_fd = -1;
    if (t->udp_sample.fd >= 0) {
        if (!t->udp_sample.borrowed_probe_fd && t->udp_sample.fd != t->fd)
            op_close(t->udp_sample.fd);
        t->udp_sample.fd = -1;
        t->udp_sample.borrowed_probe_fd = 0;
    }
    if (t->udp_sample.has_fd_alt && t->udp_sample.fd_alt >= 0) {
        if (t->udp_sample.fd_alt != t->fd)
            op_close(t->udp_sample.fd_alt);
        t->udp_sample.fd_alt = -1;
        t->udp_sample.has_fd_alt = 0;
    }
    if (t->tcp_sample) {
        fp_tcp_punch_sample_free(t->tcp_sample);
        t->tcp_sample = NULL;
    }
    close_cgn_sidecar(t);
    close_tcp_candidates(t);
    close_udp_candidates(t);
    probe_socket_close(t);
    tcp_spray_close(c, t);
    tcp_array_close(c, t);
    op_buffer_clear(&t->alternate_rx);
    emit(c, FASTP2P_EVENT_TUNNEL, t->id, 0,
         t->transport == FASTP2P_TRANSPORT_TCP ? "TCP tunnel connected" : "QUIC tunnel connected");
    if (t->relay_wait) {
        /* Join the relay, and (on the side that owns the session) tell the far
         * endpoint which relay to punch so it can join the same session. */
        relay_join(c, index);
        if (t->session_owner)
            push_session_to(c, t->relay_peer, t->session, t->secret, t->peer, t->transport,
                            0);
        return;
    }
    for (int i = 0; i < NA; ++i)
        if (c->apps[i].used && c->apps[i].local && c->apps[i].tunnel_index == index) {
            c->apps[i].link_deadline = mono() + 20 * NS;
        }
    if (t->session_owner)
        push_session(c, t, NULL);
    else
        bind_pending_key(c, index);
}
static int overlay_slot(fastp2p_client *c) {
    for (int i = 0; i < NO; ++i)
        if (!c->overlays[i].used) {
            overlay *o = &c->overlays[i];
            memset(o, 0, sizeof(*o));
            o->fd = o->socks_udp = -1;
            o->app_index = o->tunnel_index = -1;
            o->used = 1;
            o->activity = mono();
            o->deadline = o->activity + 5 * NS;
            return i;
        }
    emit(c, FASTP2P_EVENT_ERROR, 0, FASTP2P_ELIMIT, "overlay connection limit reached");
    return -1;
}
static int overlay_data(fastp2p_client *c, int oi, const uint8_t *data, size_t len) {
    overlay *o = &c->overlays[oi];
    uint8_t payload[8 + 4096];
    if (len > 4096 || o->tunnel_index < 0)
        return -1;
    op_put64(payload, o->id);
    memcpy(payload + 8, data, len);
    o->activity = mono();
    c->tunnels[o->tunnel_index].last_payload = mono();
    return tseal(c, &c->tunnels[o->tunnel_index], TUN_DATA, payload, len + 8);
}
static void request_overlay(fastp2p_client *c, int oi) {
    overlay *o = &c->overlays[oi];
    app *a = &c->apps[o->app_index];
    json_object *j = json_object_new_object();
    op_ju(j, "id", o->id);
    op_js(j, "dstIP", a->socks ? o->socks.host : a->destination);
    op_ju(j, "dstPort", a->socks ? o->socks.port : a->dst_port);
    op_js(j, "protocol", o->udp ? "udp" : "tcp");
    if (a->socks)
        op_ju(j, "socks5", 1);
    const char *text = json_object_to_json_string_ext(j, JSON_C_TO_STRING_PLAIN);
    int rv = tseal(c, &c->tunnels[o->tunnel_index], TUN_OPEN, text, strlen(text));
    json_object_put(j);
    if (rv) {
        close_overlay(c, oi, 1);
        return;
    }
    o->waiting = 1;
    o->deadline = mono() + (a->socks ? 15 : 5) * NS;
}
static void socks_failure(fastp2p_client *c, int oi, unsigned status) {
    overlay *o = &c->overlays[oi];
    if (o->socks_state == S_FLOW) {
        close_overlay(c, oi, 1);
        return;
    }
    if (o->socks_state == S_ACK && o->tunnel_index >= 0 &&
        c->tunnels[o->tunnel_index].state == T_ACTIVE) {
        json_object *j = json_object_new_object();
        op_ju(j, "id", o->id);
        tjson_sealed(c, &c->tunnels[o->tunnel_index], TUN_CLOSE, j);
        json_object_put(j);
    }
    uint8_t reply[OP_SOCKS_MAX_REPLY];
    size_t length = op_socks_reply(reply, status, NULL);
    if (op_buffer_add(&o->tx, reply, length, OP_QUEUE_LIMIT)) {
        o->socks_state = S_CLOSING;
        close_overlay(c, oi, 0);
        return;
    }
    o->socks_state = S_CLOSING;
    o->deadline = mono() + NS;
}
static void overlay_ack(fastp2p_client *c, int oi, unsigned status) {
    overlay *o = &c->overlays[oi];
    if (!o->socks_exit) {
        if (status)
            return;
        json_object *ack = json_object_new_object();
        op_ju(ack, "id", o->id);
        tjson_sealed(c, &c->tunnels[o->tunnel_index], TUN_OPEN_ACK, ack);
        json_object_put(ack);
        return;
    }
    op_addr local;
    memset(&local, 0, sizeof(local));
    if (o->fd >= 0)
        op_addr_socketname(o->fd, &local);
    if (!local.len)
        op_addr_from_text(&local, "0.0.0.0", 0); /* the old all-zero answer */
    char ip[OP_ADDR_TEXT], remote[OP_ADDR_TEXT];
    if (op_addr_text(&local, ip, sizeof(ip)))
        snprintf(ip, sizeof(ip), "%s", "0.0.0.0");
    if (op_addr_text(&o->source, remote, sizeof(remote)))
        snprintf(remote, sizeof(remote), "%s", "0.0.0.0");
    json_object *j = json_object_new_object();
    op_ju(j, "id", o->id);
    op_ju(j, "reply", status);
    op_js(j, "boundIP", ip);
    op_ju(j, "boundPort", op_addr_port(&local));
    op_js(j, "remoteIP", remote);
    tjson_sealed(c, &c->tunnels[o->tunnel_index], TUN_OPEN_ACK, j);
    json_object_put(j);
}
static void socks_acknowledged(fastp2p_client *c, int oi, json_object *ack) {
    overlay *o = &c->overlays[oi];
    if (!ack || !json_object_is_type(ack, json_type_object)) {
        emit(c, FASTP2P_EVENT_ERROR, 0, FASTP2P_EIO, "SOCKS5 exit requires a compatible fastp2p client");
        socks_failure(c, oi, 7);
        return;
    }
    if (op_integer(ack, "id") != o->id)
        return;
    uint64_t status = op_integer(ack, "reply"), port = op_integer(ack, "boundPort");
    if (!op_get(ack, "reply") || status > 8 || port > UINT16_MAX) {
        socks_failure(c, oi, 1);
        return;
    }
    if (status) {
        socks_failure(c, oi, (unsigned)status);
        return;
    }
    o->waiting = 0;
    if (o->socks_state == S_FLOW) {
        op_addr remote;
        if (op_addr_from_text(&remote, op_string(ack, "remoteIP"), o->socks.port))
            close_overlay(c, oi, 1);
        else
            op_addr_copy(&o->socks_peer, &remote);
        return;
    }
    op_addr address;
    if (op_addr_from_text(&address, op_string(ack, "boundIP"), (uint16_t)port)) {
        socks_failure(c, oi, 1);
        return;
    }
    uint8_t reply[OP_SOCKS_MAX_REPLY];
    size_t length = op_socks_reply(reply, 0, &address);
    if (op_buffer_add(&o->tx, reply, length, OP_QUEUE_LIMIT)) {
        close_overlay(c, oi, 1);
        return;
    }
    o->socks_state = S_STREAM;
}
static overlay *socks_parent(fastp2p_client *c, uint64_t id) {
    for (int i = 0; i < NO; ++i)
        if (c->overlays[i].used && c->overlays[i].id == id && c->overlays[i].socks_state == S_UDP)
            return &c->overlays[i];
    return NULL;
}
static void socks_udp_reply(fastp2p_client *c, int oi, const uint8_t *data, size_t len) {
    overlay *o = &c->overlays[oi], *parent = socks_parent(c, o->socks_parent);
    if (!parent || o->waiting || len > 4096 || !parent->socks_peer.len || !o->socks_peer.len)
        return;
    uint8_t packet[4096 + OP_SOCKS_MAX_REPLY];
    size_t header = op_socks_reply(packet, 0, &o->socks_peer);
    packet[0] = 0;
    memcpy(packet + header, data, len);
    op_sendto(parent->socks_udp, packet, len + header, MSG_DONTWAIT, &parent->socks_peer.u.sa,
              parent->socks_peer.len);
}
static void tick_socks_udp(fastp2p_client *c, int index) {
    overlay *parent = &c->overlays[index];
    app *a = &c->apps[parent->app_index];
    for (int k = 0; k < 8; ++k) {
        uint8_t packet[4360];
        op_addr from;
        memset(&from, 0, sizeof(from));
        from.len = (op_socklen)sizeof(from.u.storage);
        op_ssize n = op_recvfrom(parent->socks_udp, packet, sizeof(packet),
                                 MSG_DONTWAIT | OP_MSG_TRUNC, &from.u.sa, &from.len);
        if (n > (op_ssize)sizeof(packet) || (n < 0 && errno == EMSGSIZE))
            continue; /* oversized association datagram: drop, never forward truncated */
        if (n < 0)
            break;
        op_addr_normalize(&from);
        if (!op_addr_equal(&from, &parent->source) ||
            (op_addr_port(&parent->socks_peer) &&
             op_addr_port(&from) != op_addr_port(&parent->socks_peer)) ||
            n < 4 || packet[0] || packet[1] || packet[2])
            continue;
        char host[256];
        uint16_t port;
        int header = op_socks_address(packet + 3, (size_t)n - 3, host, &port);
        if (header <= 0 || !port || (size_t)n - 3 - (size_t)header > 4096 || a->tunnel_index < 0 ||
            !a->synced || mono() < a->ready_at)
            continue;
        parent->socks_peer = from;
        int oi = -1, flows = 0;
        for (int i = 0; i < NO; ++i)
            if (c->overlays[i].used && c->overlays[i].socks_parent == parent->id) {
                ++flows;
                if (c->overlays[i].socks.port == port && !strcmp(c->overlays[i].socks.host, host))
                    oi = i;
            }
        if (oi < 0) {
            if (flows >= 32 || (oi = overlay_slot(c)) < 0)
                continue;
            overlay *o = &c->overlays[oi];
            o->fd = parent->socks_udp;
            o->udp = o->local_udp = o->connected = 1;
            o->socks_state = S_FLOW;
            o->socks_parent = parent->id;
            o->id = random_id();
            o->app_index = parent->app_index;
            o->tunnel_index = a->tunnel_index;
            strcpy(o->socks.host, host);
            o->socks.port = port;
            request_overlay(c, oi);
        }
        overlay *o = &c->overlays[oi];
        size_t length = (size_t)n - 3 - (size_t)header;
        const uint8_t *data = packet + 3 + header;
        if (o->waiting) {
            uint8_t early[4098];
            op_put16(early, (uint16_t)length);
            memcpy(early + 2, data, length);
            if (op_buffer_add(&o->early, early, length + 2, 65536))
                close_overlay(c, oi, 1);
        } else if (overlay_data(c, oi, data, length))
            close_overlay(c, oi, 1);
    }
}
static void tick_socks(fastp2p_client *c, uint64_t now) {
    for (int i = 0; i < NO; ++i) {
        overlay *o = &c->overlays[i];
        if (!o->used || !o->socks_state || o->socks_state == S_STREAM || o->socks_state == S_FLOW)
            continue;
        if (flush(o->fd, &o->tx)) {
            close_overlay(c, i, 0);
            continue;
        }
        if (o->socks_state == S_CLOSING) {
            if (!op_buffer_size(&o->tx) || now > o->deadline)
                close_overlay(c, i, 0);
            continue;
        }
        app *a = &c->apps[o->app_index];
        if (o->socks_state == S_UDP) {
            uint8_t byte;
            op_ssize n = op_recv(o->fd, &byte, 1, MSG_DONTWAIT);
            if (n >= 0 || (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) {
                close_overlay(c, i, 1);
                continue;
            }
            tick_socks_udp(c, i);
            continue;
        }
        if (now > o->deadline) {
            socks_failure(c, i, 4);
            continue;
        }
        if (o->socks_state == S_TUNNEL) {
            if (a->tunnel_index >= 0 && a->synced && now >= a->ready_at) {
                o->tunnel_index = a->tunnel_index;
                o->socks_state = S_ACK;
                request_overlay(c, i);
            }
            continue;
        }
        if (o->socks_state == S_ACK)
            continue;
        if (read_socket(o->fd, &o->socks_rx, 65536)) {
            close_overlay(c, i, 0);
            continue;
        }
        for (int step = 0; step < 3 && o->socks_state == S_HANDSHAKE; ++step) {
            uint8_t reply[OP_SOCKS_MAX_REPLY];
            size_t used, length;
            int rv = op_socks_step(&o->socks,
                                   o->socks_rx.data ? o->socks_rx.data + o->socks_rx.offset : NULL,
                                   op_buffer_size(&o->socks_rx), &used, a->socks_user,
                                   a->socks_password, reply, &length);
            if (length && op_buffer_add(&o->tx, reply, length, OP_QUEUE_LIMIT)) {
                close_overlay(c, i, 0);
                break;
            }
            if (used) {
                OPENSSL_cleanse(o->socks_rx.data + o->socks_rx.offset, used);
                op_buffer_consume(&o->socks_rx, used);
            }
            if (rv < 0) {
                o->socks_state = S_CLOSING;
                o->deadline = now + NS;
                break;
            }
            if (!rv)
                break;
            if (rv != 2)
                continue;
            if (o->socks.command == 1) {
                o->socks_state = S_TUNNEL;
                o->deadline = now + 45 * NS;
                break;
            }
            op_addr requested;
            /* The association accepts only datagrams from the TCP peer.
             * An unspecified request leaves its UDP endpoint to be learned. */
            if (op_addr_from_text(&requested, o->socks.host, 0) ||
                (!op_addr_equal(&requested, &o->source) &&
                 strcmp(o->socks.host, "0.0.0.0") && strcmp(o->socks.host, "::"))) {
                socks_failure(c, i, 2);
                break;
            }
            op_addr local;
            memset(&local, 0, sizeof(local));
            if (op_addr_socketname(o->fd, &local)) {
                socks_failure(c, i, 1);
                break;
            }
            o->socks_udp = socket_bound_addr(1, &local, 0, 0);
            if (o->socks_udp < 0) {
                socks_failure(c, i, 1);
                break;
            }
            op_addr_copy(&o->socks_peer, &o->source);
            op_addr_set_port(&o->socks_peer, o->socks.port);
            op_addr_set_port(&local, socket_port(o->socks_udp));
            length = op_socks_reply(reply, 0, &local);
            if (op_buffer_add(&o->tx, reply, length, OP_QUEUE_LIMIT)) {
                close_overlay(c, i, 0);
                break;
            }
            op_buffer_clear(&o->socks_rx);
            o->socks_state = S_UDP;
        }
    }
}
static void report_apps(fastp2p_client *c) {
    json_object *root = json_object_new_object(), *list = json_object_new_array();
    for (int i = 0; i < NA; ++i) {
        app *a = &c->apps[i];
        if (!a->used || !a->local || a->sdwan)
            continue;
        json_object *j = json_object_new_object();
        op_js(j, "appName", a->name);
        op_js(j, "protocol", a->socks ? "socks5" : (a->udp ? "udp" : "tcp"));
        op_js(j, "peerNode", a->peer);
        op_js(j, "dstHost", a->destination);
        op_ju(j, "dstPort", a->dst_port);
        op_ju(j, "srcPort", a->port);
        op_ju(j, "enabled", 1);
        if (a->relay_node[0])
            op_js(j, "relayNode", a->relay_node);
        const tunnel *link = a->tunnel_index >= 0 ? &c->tunnels[a->tunnel_index] : NULL;
        int ready = a->synced && link && tunnel_ready(link);
        op_ju(j, "isActive", ready);
        op_ju(j, "linkReady", ready);
        if (ready)
            op_js(j, "linkMode", link->relay_wait ? "relay" : link->mode);
        json_object_array_add(list, j);
    }
    json_object_object_add(root, "Apps", list);
    ws_json(c, 6, 3, root);
    json_object_put(root);
}
static unsigned count_active_relays(const fastp2p_client *c) {
    if (!c)
        return 0;
    unsigned active = 0;
    for (int i = 0; i < NRL; ++i)
        if (c->relays[i].used)
            ++active;
    return active;
}

static void report_sdwan(fastp2p_client *c, uint64_t now) {
    fp_sdwan *state = c->sdwan;
    if (!state || c->state != FASTP2P_ONLINE || now < c->sdwan_report_at)
        return;
    int active = fp_sdwan_active(state) ? 1 : 0;
    c->sdwan_report_at = now + (active ? 5 : 60) * NS;
    json_object *root = json_object_new_object(), *links = json_object_new_array();
    op_ju(root, "active", (uint64_t)active);
    op_ju(root, "activeRelays", count_active_relays(c));
    op_js(root, "mode", state->central ? "central" : "mesh");
    if (state->central)
        op_js(root, "center", state->center);
    if (!active && state->error[0])
        op_js(root, "error", state->error);
    op_js(root, "nat", state->nat_backend == 3 ? "pf"
                      : state->nat_backend == 2 ? "iptables"
                      : state->nat_backend == 1 ? "nft" : "none");
    if (state->nat_warning[0])
        op_js(root, "natWarning", state->nat_warning);
    op_ju(root, "rxFromPeer", state->rx_from_peer);
    op_ju(root, "rxToTun", state->rx_packets);
    op_ju(root, "rxPackets", state->rx_packets);
    op_ju(root, "txPackets", state->tx_packets);
    op_ju(root, "dropRoute", state->drop_route);
    op_ju(root, "dropLink", state->drop_link);
    op_ju(root, "dropParse", state->drop_parse);
    json_object_object_add(root, "links", links);
    for (unsigned i = 0; i < state->peer_count; ++i) {
        int index = state->peers[i].app_index;
        if (index < 0)
            continue;
        const app *a = &c->apps[index];
        const tunnel *t = a->tunnel_index >= 0 ? &c->tunnels[a->tunnel_index] : NULL;
        json_object *link = json_object_new_object();
        op_js(link, "peer", a->peer);
        if (a->synced && t && tunnel_ready(t)) {
            op_js(link, "state", t->relay_wait ? "relay" : "direct");
            if (t->relay_wait)
                op_js(link, "relay", t->peer);
            else if (t->family >= 0)
                op_ju(link, "family", t->family == OP_FAM_V6 ? 6 : 4);
        } else
            op_js(link, "state", "connecting");
        json_object_array_add(links, link);
    }
    ws_json(c, 6, 11, root);
    json_object_put(root);
}

static int rule_protocol(fastp2p_client *c, int index, const char *protocol) {
    app *a = &c->apps[index];
    if (!strcmp(protocol, "socks5"))
        return a->socks;
    if (!strcmp(protocol, "udp"))
        return a->udp && !a->socks;
    return !a->udp && !a->socks;
}
static void remove_rule(fastp2p_client *c, int index) {
    app *a = &c->apps[index];
    for (int i = 0; i < NO; ++i)
        if (c->overlays[i].used && c->overlays[i].app_index == index)
            close_overlay(c, i, 0);
    if (a->tunnel_index >= 0)
        close_tunnel(c, a->tunnel_index, "rule removed");
    if (a->fd >= 0)
        op_close(a->fd);
    memset(a, 0, sizeof(*a));
    a->fd = -1;
    a->tunnel_index = -1;
}
static void apply_rule(fastp2p_client *c, json_object *j) {
    uint64_t src = op_integer(j, "srcPort"), dst = op_integer(j, "dstPort");
    int transport_tcp = (op_integer(j, "punchPriority") & 2) != 0;
    const char *protocol = op_string(j, "protocol");
    const char *bind_ip = op_string(j, "whitelist");
    json_object *bind_field;
    op_addr bind_address;
    if (json_object_object_get_ex(j, "whitelist", &bind_field) &&
        (!json_object_is_type(bind_field, json_type_string) ||
         strlen(bind_ip) != (size_t)json_object_get_string_len(bind_field) ||
         (*bind_ip && op_addr_from_text(&bind_address, bind_ip, 0)))) {
        emit(c, FASTP2P_EVENT_ERROR, 0, FASTP2P_EINVAL, "invalid forwarding listen address");
        return;
    }
    /* Re-applying a rule (edit, re-enable, or a fresh RULE_SYNC) replaces the
     * one with the same identity rather than being rejected as a duplicate. */
    if (src && src <= 65535 && *protocol)
        for (int i = 0; i < NA; ++i)
            if (c->apps[i].used && c->apps[i].local && c->apps[i].port == src &&
                rule_protocol(c, i, protocol)) {
                remove_rule(c, i);
                break;
            }
    if (src && src <= 65535 && !strcmp(protocol, "socks5")) {
            /* A SOCKS5 exit has no fixed destination: the target is chosen by each
             * client request and resolved at the peer. The console still picks the
             * local entry port, so honour it here instead of requiring dstPort. */
            const char *user = op_string(j, "Username"), *password = op_string(j, "Password");
            fastp2p_socks5 proxy = {.struct_size = sizeof(proxy),
                                   .name = op_string(j, "appName"),
                                   .bind_ip = *bind_ip ? bind_ip : NULL,
                                   .local_port = (uint16_t)src,
                                   .peer_node = op_string(j, "peerNode"),
                                   .transport = transport_tcp ? FASTP2P_TRANSPORT_TCP
                                                              : FASTP2P_TRANSPORT_QUIC,
                                   .username = *user ? user : NULL,
                                   .password = *password ? password : NULL};
            if (!*user != !*password) {
                emit(c, FASTP2P_EVENT_ERROR, 0, FASTP2P_EINVAL,
                     "SOCKS5 needs both a username and a password, or neither");
            } else {
                uint64_t id = 0;
                int rv = fastp2p_client_add_socks5(c, &proxy, &id);
                if (rv)
                    emit(c, FASTP2P_EVENT_ERROR, 0, rv, "could not add SOCKS5 forwarding rule");
                else {
                    /* add_socks5 predates named relays, so apply the console's
                     * choice to the app it just created rather than widening the
                     * public ABI. */
                    const char *relay = op_string(j, "relayNode");
                    /* Accept both spellings: the console sends NoRelay, while a rule
                     * stored without a descriptor keeps the key as written by hand. */
                    int no_relay = op_flag(j, "NoRelay") || op_flag(j, "noRelay");
                    for (int i = 0; i < NA; ++i)
                        if (c->apps[i].used && c->apps[i].id == id) {
                            if (*relay && valid_node(relay))
                                copy_string(c->apps[i].relay_node,
                                            sizeof(c->apps[i].relay_node), relay);
                            c->apps[i].no_relay = no_relay;
                            break;
                        }
                }
            }
        } else if (src && src <= 65535 && dst && dst <= 65535) {
            fastp2p_forward f = {.struct_size = sizeof(f),
                              .name = op_string(j, "appName"),
                              .bind_ip = *bind_ip ? bind_ip : NULL,
                              .local_port = (uint16_t)src,
                              .peer_node = op_string(j, "peerNode"),
                              .destination_host = op_string(j, "dstHost"),
                              .destination_port = (uint16_t)dst,
                              .protocol = op_string(j, "protocol"),
                              .transport = transport_tcp ? FASTP2P_TRANSPORT_TCP
                                                          : FASTP2P_TRANSPORT_QUIC,
                              .relay_node = op_string(j, "relayNode")};
            int rv = fastp2p_client_add_forward(c, &f, NULL);
            if (rv)
                emit(c, FASTP2P_EVENT_ERROR, 0, rv, "could not add gateway forwarding rule");
        }
}

static void rename_peer(fastp2p_client *c, const char *old_name, const char *name) {
    if (!valid_node(old_name) || !valid_node(name) || !strcmp(old_name, name))
        return;
    for (int i = 0; i < NT; ++i) {
        tunnel *t = &c->tunnels[i];
        if (t->state && (!strcmp(t->peer, old_name) || !strcmp(t->relay_peer, old_name)))
            close_tunnel(c, i, NULL);
    }
    for (int i = 0; i < NA; ++i) {
        app *a = &c->apps[i];
        if (!a->used || !a->local)
            continue;
        int peer = !strcmp(a->peer, old_name);
        int relay = !strcmp(a->relay_node, old_name);
        if (peer)
            strcpy(a->peer, name);
        if (relay)
            strcpy(a->relay_node, name);
        if (peer || relay) {
            a->attempts = 0;
            a->lan_tried = 0;
            a->peer_lookup_state = 0;
            a->peer_lookup_deadline = 0;
            a->udp_direct_tried = 0;
            a->udp_reverse6_retry = 0;
            a->ipv4_retry = 0;
            a->relay_requested = 0;
            a->relay_failed_count = 0;
            a->pre_relay[0] = 0;
            a->retry = 0;
        }
    }
}

static void app_learn_pre_relay(fastp2p_client *c, const char *peer, json_object *j,
                                int transport_filter) {
    if (!c || !peer || !*peer || !j || !fastp2p_env_enabled("FASTP2P_PRE_RELAY", 1))
        return;
    const char *pr_udp = op_string(j, "preRelay");
    const char *pr_tcp = op_string(j, "preRelayTcp");
    for (int i = 0; i < NA; ++i) {
        if (!c->apps[i].used || !c->apps[i].local || strcmp(c->apps[i].peer, peer) != 0)
            continue;
        int is_tcp = (c->apps[i].transport == FASTP2P_TRANSPORT_TCP);
        if (transport_filter >= 0 && is_tcp != transport_filter)
            continue;
        const char *chosen = (transport_filter < 0 && is_tcp) ? pr_tcp : pr_udp;
        if (valid_node(chosen) && strcmp(chosen, c->node) != 0 && strcmp(chosen, peer) != 0)
            copy_string(c->apps[i].pre_relay, sizeof(c->apps[i].pre_relay), chosen);
    }
}

static void learn_cgn_hint(fastp2p_client *c, json_object *j) {
    if (!c || !j)
        return;
    json_object *hint = op_get(j, "cgnHint");
    if (hint && json_object_is_type(hint, json_type_object)) {
        uint64_t hb = op_integer(hint, "blades");
        uint64_t hpba = op_integer(hint, "pbaSize");
        uint64_t hka = op_integer(hint, "keepaliveSec");
        if (hb <= 32ull)
            c->cgn_hint_blades = (uint8_t)hb;
        if (hpba <= 65535ull)
            c->cgn_hint_pba_size = (uint16_t)hpba;
        if (hka >= 1ull && hka <= 300ull)
            c->cgn_hint_keepalive_s = (uint16_t)hka;
    }
}

static void control_message(fastp2p_client *c, uint16_t main, uint16_t sub, const uint8_t *data,
                            size_t len) {
    c->last_rx = mono();
    if (main == 1) {
        if (len != 8) {
            emit(c, FASTP2P_EVENT_ERROR, 0, FASTP2P_EIO, "invalid gateway heartbeat");
            return;
        }
        uint64_t now = wall();
        uint64_t now_mono = mono();
        uint64_t server = op_u64(data);
        if (c->heartbeat_at && now_mono > c->heartbeat_at && now_mono - c->heartbeat_at < 3 * NS) {
            uint64_t sample_ns = now_mono - c->heartbeat_at;
            c->ws_rtt_ns = c->ws_rtt_ns ? (c->ws_rtt_ns * 3u + sample_ns) / 4u : sample_ns;
        }
        if (c->heartbeat_sent && now >= c->heartbeat_sent && now - c->heartbeat_sent < 3 * NS &&
            now <= INT64_MAX && server <= INT64_MAX) {
            int64_t delta =
                (int64_t)(c->heartbeat_sent + (now - c->heartbeat_sent) / 2) - (int64_t)server;
            if (delta >= -(int64_t)(86400 * NS) && delta <= (int64_t)(86400 * NS))
                c->clock_delta = delta;
        }
        emit(c, FASTP2P_EVENT_HEARTBEAT, 0, 0, "gateway heartbeat received");
        return;
    }
    uint64_t sender = 0;
    if (main == 3 &&
        (sub == PUSH_CONNECT || sub == PUSH_CONNECT_REPLY || sub == PUSH_READY ||
         sub == PUSH_SESSION || sub == PUSH_SESSION_ACK)) {
        if (len < 16 || op_u64(data + 8) != c->node_id)
            return;
        sender = op_u64(data);
        data += 16;
        len -= 16;
        if (main == 3 && sub == PUSH_CONNECT) {
            /* The receiving side of the same offer: its presence or absence decides
             * whether the gateway delivered the push or the peer ignored it. */
            char got[180];
            snprintf(got, sizeof(got), "connect request received from id %llu (%u bytes)",
                     (unsigned long long)sender, (unsigned)len);
            emit(c, FASTP2P_EVENT_TUNNEL, 0, 0, got);
        }
    }
    if (main == 3 && sub == PUSH_READY) {
        json_object *ready = op_json(data, len);
        int prediction = op_integer(ready, "tcpPredictReady") == 1;
        int udp_prepared = op_integer(ready, "udpPunchReady") == 1;
        if (prediction || udp_prepared) {
            int ti = tunnel_by_id(c, op_integer(ready, "id"));
            if (ti >= 0 && c->tunnels[ti].peer_id == sender) {
                tunnel *t = &c->tunnels[ti];
                if (prediction && (t->state == T_TIME || t->state == T_TCP_CONNECT))
                    t->tcp_predict_ready = 1;
                if (udp_prepared && t->udp_punch_role == UDP_PUNCH_SEND &&
                    (t->state == T_TIME || t->state == T_PUNCH))
                    t->udp_punch_ready = 1;
            }
        }
        if (ready)
            json_object_put(ready);
        if (prediction || udp_prepared)
            return;
        for (int i = 0; i < NT; ++i)
            if (c->tunnels[i].state && c->tunnels[i].peer_id == sender)
                c->tunnels[i].notified = 1;
        return;
    }
    if (main == 3 && sub == 7) {
        report_apps(c);
        return;
    }
    if (main == 3 && sub == 11) {
        if (c->login_ok && c->report_ok && !c->stopping && c->restart_handler) {
            emit(c, FASTP2P_EVENT_TUNNEL, 0, 0, "gateway requested restart; re-measuring the NAT");
            c->restart_remeasure = 1;
            c->path_remeasure_at = 0;
            c->path_recheck_at = 0;
            c->in_callback = 1;
            c->restart_handler(c->restart_user);
            c->in_callback = 0;
        }
        return;
    }
    json_object *j = op_json(data, len);
    if (!j || !json_object_is_type(j, json_type_object)) {
        if (j)
            json_object_put(j);
        return;
    }
    if (main == 0) {
        if (strcmp(op_string(j, "protocol"), WIRE_PROTOCOL) || op_integer(j, "error") || op_integer(j, "token") != c->token) {
            emit(c, FASTP2P_EVENT_ERROR, 0, FASTP2P_EIO, "gateway rejected login");
            c->stopping = 1;
        } else {
            if (c->automatic_node || op_integer(j, "nodeRename") == 1) {
                const char *assigned = op_string(j, "node");
                if (!valid_node(assigned)) {
                    emit(c, FASTP2P_EVENT_ERROR, 0, FASTP2P_EIO, "gateway returned an invalid node name");
                    c->stopping = 1;
                    json_object_put(j);
                    return;
                }
                if (c->automatic_node || strcmp(c->node, assigned)) {
                    strcpy(c->node, assigned);
                    c->node_id = op_node_id(c->node);
                    char message[64];
                    snprintf(message, sizeof(message), "node name: %s", c->node);
                    emit(c, FASTP2P_EVENT_STATE, c->node_id, 0, message);
                    sdwan_reconcile(c);
                }
            }
            c->login_ok = 1;
            c->gateway_failures = 0;
            c->gateway_tcp_probe_v2 = op_integer(j, "tcpProbeV2") == 1;
            /* SPEC: only a V3 gateway brackets an IPv6 echo record; without
             * it this client keeps the legacy v4-only echo parsing. */
            c->gateway_tcp_probe_v3 = op_integer(j, "tcpProbeV3") == 1;
            c->gateway_tcp_probe_v4 = op_integer(j, "tcpProbeV4") == 1;
            c->tcp_nat.gateway_probe_v4 = c->gateway_tcp_probe_v4;
            learn_cgn_hint(c, j);
            /* A working login means the earlier failures were transient; without
             * this the backoff would stay at its maximum for the rest of the run. */
            c->reconnect_attempt = 0;
            if (c->report_ok)
                set_state(c, FASTP2P_ONLINE, "gateway authenticated");
        }
    } else if (main == 3 && sub == 0) {
        /* The gateway answers every push with its own result frame.  Surface it
         * so a rejected push is visible instead of silently dropped. */
        uint64_t error = op_integer(j, "error");
        const char *detail = op_string(j, "detail");
        const char *msg = op_string(j, "msg");
        if (error == 2 || !strcmp(detail, "glare-yield") || !strcmp(msg, "glare-yield")) {
            const char *peer = op_string(j, "peer");
            uint64_t hold_until = mono() + 12 * NS;
            for (int k = 0; k < NT; ++k) {
                tunnel *ex = &c->tunnels[k];
                if (!ex->state || !ex->initiator || ex->relay_wait || ex->relay_link >= 0)
                    continue;
                if (*peer && strcmp(ex->peer, peer))
                    continue;
                if (ex->state != T_REPLY && ex->state != T_PROBE &&
                    ex->state != T_TCP_SAMPLE && ex->state != T_UDP_SAMPLE)
                    continue;
                uint64_t ex_id = ex->id;
                int matched_app = 0;
                for (int ai = 0; ai < NA; ++ai) {
                    if (c->apps[ai].used && c->apps[ai].tunnel_index == k) {
                        unsigned saved_fails = c->apps[ai].fail_rounds;
                        int saved_attempts = c->apps[ai].attempts > 0 ? c->apps[ai].attempts - 1 : 0;
                        close_tunnel(c, k, NULL);
                        c->apps[ai].fail_rounds = saved_fails;
                        c->apps[ai].attempts = saved_attempts;
                        if (c->apps[ai].retry < hold_until)
                            c->apps[ai].retry = hold_until;
                        matched_app = 1;
                        break;
                    }
                }
                if (!matched_app)
                    close_tunnel(c, k, NULL);
                emit(c, FASTP2P_EVENT_TUNNEL, ex_id, 0,
                     "gateway glare-yield; releasing waiting initiator tunnel");
                break;
            }
        } else if (error) {
            const char *peer = op_string(j, "peer");
            emit(c, FASTP2P_EVENT_ERROR, 0, FASTP2P_EIO,
                 *detail ? detail : "gateway rejected a push");
            if (detail && (!strcmp(detail, "peer offline") || !strcmp(detail, "unknown peer"))) {
                int single_reply = -1, reply_count = 0;
                for (int k = 0; k < NT; ++k) {
                    tunnel *ex = &c->tunnels[k];
                    if (!ex->state || !ex->initiator || ex->relay_wait || ex->relay_link >= 0)
                        continue;
                    if (ex->state != T_REPLY && ex->state != T_PROBE &&
                        ex->state != T_TCP_SAMPLE && ex->state != T_UDP_SAMPLE)
                        continue;
                    if (*peer) {
                        if (!strcmp(ex->peer, peer)) {
                            close_tunnel(c, k, detail);
                            break;
                        }
                    } else {
                        single_reply = k;
                        ++reply_count;
                    }
                }
                if (!*peer && reply_count == 1 && single_reply >= 0)
                    close_tunnel(c, single_reply, detail);
            }
        }
    } else if (main == 6 && sub == 7) {
        c->report_ok = 1;
        learn_cgn_hint(c, j);
        if (c->login_ok)
            set_state(c, FASTP2P_ONLINE, "gateway authenticated");
    } else if (main == 3 && sub == 1) {
        const char *from = op_string(j, "from"), *mode = op_string(j, "linkMode");
        uint64_t id = op_integer(j, "id"), port = op_integer(j, "coneNatPort");
        uint64_t port6 = op_integer(j, "coneNatPort6");
        const char *peer_text = op_string(j, "fromIP");
        const char *peer_text6 = op_string(j, "fromIP6");
        op_addr peer_ip;
        /* SPEC: the two families are independent fields. Accept the request
         * when *either* measured endpoint is usable, so a v6-only peer (which
         * has nothing valid for the v4 fields an old peer reads) is no longer
         * rejected by the IPv4-only check. */
        int v4_ok = port > 0 && port <= 65535 &&
                    !op_addr_from_text(&peer_ip, peer_text, (uint16_t)port) &&
                    op_family_index(op_addr_family(&peer_ip)) == OP_FAM_V4;
        int v6_ok = port6 > 0 && port6 <= 65535 &&
                    !op_addr_from_text(&peer_ip, peer_text6, (uint16_t)port6) &&
                    op_family_index(op_addr_family(&peer_ip)) == OP_FAM_V6;
        int udp = !strcmp(mode, "udppunch") || !strcmp(mode, "udp4");
        if (valid_node(from) && sender == op_node_id(from) && id && tunnel_by_id(c, id) < 0 &&
            (v4_ok || v6_ok) &&
            (!strcmp(mode, "tcppunch") || !strcmp(mode, "tcp4") || !strcmp(mode, "intranet") ||
             udp)) {
            int req_transport = udp ? FASTP2P_TRANSPORT_QUIC : FASTP2P_TRANSPORT_TCP;
            int punch_mode = !strcmp(mode, "tcppunch") || !strcmp(mode, "udppunch");
            if (punch_mode && c->node_id && sender && c->node_id != sender) {
                for (int k = 0; k < NT; ++k) {
                    tunnel *ex = &c->tunnels[k];
                    if (!ex->state || !ex->initiator || ex->relay_wait || ex->relay_link >= 0 ||
                        ex->peer_id != sender || ex->transport != req_transport)
                        continue;
                    if (ex->state != T_PROBE && ex->state != T_TCP_SAMPLE &&
                        ex->state != T_UDP_SAMPLE && ex->state != T_REPLY)
                        continue;
                    if (c->node_id > sender) {
                        emit(c, FASTP2P_EVENT_TUNNEL, ex->id, 0,
                             "simultaneous connect glare; keeping local initiator tunnel");
                        json_object_put(j);
                        return;
                    }
                    uint64_t hold_until = mono() + 12 * NS;
                    for (int ai = 0; ai < NA; ++ai) {
                        if (c->apps[ai].used && c->apps[ai].tunnel_index == k) {
                            unsigned saved_fails = c->apps[ai].fail_rounds;
                            int saved_attempts = c->apps[ai].attempts > 0 ? c->apps[ai].attempts - 1 : 0;
                            close_tunnel(c, k, NULL);
                            c->apps[ai].fail_rounds = saved_fails;
                            c->apps[ai].attempts = saved_attempts;
                            if (c->apps[ai].retry < hold_until)
                                c->apps[ai].retry = hold_until;
                            k = NT;
                            break;
                        }
                    }
                    if (k < NT)
                        close_tunnel(c, k, NULL);
                    emit(c, FASTP2P_EVENT_TUNNEL, id, 0,
                         "simultaneous connect glare; yielding to higher-ID peer");
                    break;
                }
            }
            /* A peer may open a relay hop while our direct session with it is
             * carrying traffic. Handshake IDs isolate the two connections. */
            int ti = new_tunnel(c, from, id, req_transport, 0);
            if (ti >= 0) {
                tunnel *t = &c->tunnels[ti];
                strcpy(t->mode, mode);
                t->tcp_v2 = !strcmp(mode, "tcppunch") && op_integer(j, "tcpPunchV2") == 1;
                t->tcp_punch_immediate = t->tcp_v2 && op_integer(j, "tcpPunchImmediate") == 1;
                if (t->tcp_punch_immediate && op_integer(j, "tcpDirect") == 1)
                    t->tcp_direct_port = c->public_port;
                if (!strcmp(mode, "udppunch") && op_integer(j, "udpDirect") == 1 && has_udp_listener(c))
                    t->udp_direct_port = c->public_port;
                uint64_t reverse_port = op_integer(j, "udpReversePort");
                if (!strcmp(mode, "udppunch") && op_integer(j, "udpDirect") == 1 &&
                    !op_integer(j, "lan") && v4_ok && reverse_port <= UINT16_MAX &&
                    !op_addr_from_text(&peer_ip, peer_text, 0) && public_ipv4(&peer_ip))
                    t->udp_reverse_port = (uint16_t)reverse_port;
                uint64_t reverse6_port = op_integer(j, "udpReversePort6");
                if (!strcmp(mode, "udppunch") && op_integer(j, "udpDirect") == 1 &&
                    !op_integer(j, "lan") && v6_ok && reverse6_port && reverse6_port <= UINT16_MAX &&
                    !op_addr_from_text(&peer_ip, peer_text6, 0) && op_addr_routable(&peer_ip)) {
                    t->udp_reverse_port6 = (uint16_t)reverse6_port;
                    t->udp_reverse6_retry = op_integer(j, "udpReverse6") == 1;
                }
                t->udp_punch_order = op_integer(j, "udpPunchOrder") == 1;
                t->udp_dual_punch = op_integer(j, "udpPunchDual") == 1;
                t->udp_peer_cone = op_integer(j, "udpNatType") == NAT_CONE;
                learn_tcp_mapping_client(c, t, j);
                learn_punch_plan(t, j);
                app_learn_pre_relay(c, from, j, t->transport == FASTP2P_TRANSPORT_TCP ? 1 : 0);
                learn_sym_window_client(c, t, j);
                report_peer_tcp_mapping(c, t, j);
                {
                    char punch_text[OP_ADDR_TEXT];
                    if (v4_ok)
                        tunnel_learn_peer(t, punch_peer_text(c, t->peer, peer_text, punch_text,
                                                             sizeof(punch_text)), port);
                    if (v6_ok)
                        tunnel_learn_peer(t, peer_text6, port6);
                }
                t->server = op_integer(j, "isServer") != 0;
                t->lan = op_integer(j, "lan") != 0;
                if (t->lan) {
                    /* The peer's private endpoint: its listening port, not the NAT
                     * mapping it published for the public path. Check fromIPLanList
                     * against all local private interfaces first so a multi-NIC host
                     * (e.g. router WAN + br-lan) locks onto the shared subnet. */
                    uint64_t lan_port = op_integer(j, "lanPort");
                    char chosen_peer[OP_ADDR_TEXT] = "", chosen_local[OP_ADDR_TEXT] = "";
                    int same_sub = 0;
                    if (lan_port > 0 && lan_port <= 65535 &&
                        lan_resolve_peer_ipv4(c, j, chosen_peer, chosen_local, &same_sub)) {
                        t->lan_cross_subnet = !same_sub;
                        address_copy(t->lan_local_ip, chosen_local);
                        tunnel_set_lan_peer(t, chosen_peer, (uint16_t)lan_port);
                    }
                    char note[160];
                    snprintf(note, sizeof(note), "LAN punch target %s:%llu (local %s, sameSubnet=%d)",
                             chosen_peer[0] ? chosen_peer : op_string(j, "fromIPLan"),
                             (unsigned long long)lan_port,
                             chosen_local[0] ? chosen_local : c->local_ip[OP_FAM_V4], same_sub);
                    emit(c, FASTP2P_EVENT_TUNNEL, t->id, 0, note);
                }
                if (!strcmp(mode, "udp4") && t->server)
                    close_tunnel(c, ti, "direct UDP listener is not supported; use UDP punching");
                else if (!udp && strcmp(mode, "tcppunch")) {
                    t->local_port = t->mapped_port = c->public_port;
                    probe_complete(c, ti);
                } else if (start_probe(c, ti))
                    close_tunnel(c, ti, "NAT probe could not start");
            }
        } else
            emit(c, FASTP2P_EVENT_ERROR, id, FASTP2P_EINVAL, "peer connection request rejected");
    } else if (main == 3 && sub == 2) {
        int ti = tunnel_by_id(c, op_integer(j, "id"));
        if (ti >= 0) {
            tunnel *t = &c->tunnels[ti];
            uint64_t port = op_integer(j, "coneNatPort");
            uint64_t port6 = op_integer(j, "coneNatPort6");
            const char *peer_text = op_string(j, "fromIP");
            const char *peer_text6 = op_string(j, "fromIP6");
            op_addr ip;
            int v4_ok = port > 0 && port <= 65535 &&
                        !op_addr_from_text(&ip, peer_text, (uint16_t)port) &&
                        op_family_index(op_addr_family(&ip)) == OP_FAM_V4;
            int v6_ok = !t->ipv4_only && port6 > 0 && port6 <= 65535 &&
                        !op_addr_from_text(&ip, peer_text6, (uint16_t)port6) &&
                        op_family_index(op_addr_family(&ip)) == OP_FAM_V6;
            if (t->state == T_REPLY && sender == t->peer_id &&
                !strcmp(t->peer, op_string(j, "from")) && !op_integer(j, "error") &&
                (v4_ok || v6_ok)) {
                {
                    char punch_text[OP_ADDR_TEXT];
                    if (v4_ok)
                        tunnel_learn_peer(t, punch_peer_text(c, t->peer, peer_text, punch_text,
                                                             sizeof(punch_text)), port);
                    if (v6_ok)
                        tunnel_learn_peer(t, peer_text6, port6);
                }
                t->tcp_v2 = t->tcp_v2 && op_integer(j, "tcpPunchV2") == 1;
                t->tcp_punch_immediate = t->tcp_v2 && op_integer(j, "tcpPunchImmediate") == 1;
                uint64_t direct_port = op_integer(j, "tcpDirectPort");
                if (t->tcp_punch_immediate && direct_port <= UINT16_MAX)
                    t->tcp_direct_port = (uint16_t)direct_port;
                uint64_t udp_port = op_integer(j, "udpDirectPort");
                if (t->transport == FASTP2P_TRANSPORT_QUIC && !t->skip_udp_direct && !t->relay_wait &&
                    udp_port <= UINT16_MAX)
                    t->udp_direct_port = (uint16_t)udp_port;
                learn_tcp_mapping_client(c, t, j);
                learn_punch_plan(t, j);
                app_learn_pre_relay(c, t->peer, j, t->transport == FASTP2P_TRANSPORT_TCP ? 1 : 0);
                learn_sym_window_client(c, t, j);
                report_peer_tcp_mapping(c, t, j);
                /* The peer's private endpoint can arrive on the reply too. Only the
                 * request side used to read it, so the same pair took the LAN when the
                 * peer started the round and the public path when we did. */
                if (t->lan || op_integer(j, "lan") != 0) {
                    uint64_t lan_port = op_integer(j, "lanPort");
                    char chosen_peer[OP_ADDR_TEXT] = "", chosen_local[OP_ADDR_TEXT] = "";
                    int same_sub = 0;
                    if (lan_port > 0 && lan_port <= 65535 &&
                        lan_resolve_peer_ipv4(c, j, chosen_peer, chosen_local, &same_sub)) {
                        t->lan = 1;
                        t->lan_cross_subnet = !same_sub;
                        address_copy(t->lan_local_ip, chosen_local);
                        tunnel_set_lan_peer(t, chosen_peer, (uint16_t)lan_port);
                        char note[160];
                        snprintf(note, sizeof(note),
                                 "LAN punch target %s:%llu (local %s, sameSubnet=%d)",
                                 chosen_peer, (unsigned long long)lan_port,
                                 chosen_local[0] ? chosen_local : c->local_ip[OP_FAM_V4], same_sub);
                        emit(c, FASTP2P_EVENT_TUNNEL, t->id, 0, note);
                    }
                }
                int family = choose_punch_family(c, t);
                t->udp_reverse6_supported = family == OP_FAM_V6 && t->udp_reverse_port6 &&
                                            op_integer(j, "udpReverse6Cap") == 1;
                uint16_t reverse = 0;
                if (t->udp_reverse6_supported && op_integer(j, "udpReverse6") == 1) {
                    reverse = t->udp_reverse_port6;
                    t->udp_reverse6_retry = 1;
                } else if (family == OP_FAM_V4 && op_integer(j, "udpReverse") == 1) {
                    reverse = t->udp_reverse_port;
                }
                if (reverse) {
                    t->server = 1;
                    t->family = family;
                    t->attempted_ipv6 = family == OP_FAM_V6;
                    t->udp_direct_port = reverse;
                    t->state = T_UDP_DIRECT;
                    t->deadline = mono() + UDP_DIRECT_WAIT + 500 * MS;
                    emit(c, FASTP2P_EVENT_TUNNEL, t->id, 0, family == OP_FAM_V6
                        ? "Waiting on the IPv6 UDP listener for reverse dialing"
                        : "Waiting on the mapped UDP listener for reverse dialing");
                    json_object_put(j);
                    return;
                }
                t->udp_dual_punch = op_integer(j, "udpPunchDual") == 1;
                t->udp_peer_cone = op_integer(j, "udpNatType") == NAT_CONE;
                /* The reply carries the window the responder will honour; without
                 * this the initiator had nothing to spray even when it was offered. */
                t->udp_punch_order = op_integer(j, "udpPunchOrder") == 1;
                learn_sym_window_client(c, t, j);
                t->udp_punch_role = ordered_udp_role(c, t);
                int64_t delay = 0;
                if (!t->tcp_punch_immediate && !t->udp_punch_role) {
                    uint64_t ts = op_integer(j, "punchts"), local = wall();
                    uint64_t difference = ts >= local ? ts - local : local - ts;
                    if (ts > INT64_MAX || local > INT64_MAX || difference > 2 * 86400 * NS) {
                        close_tunnel(c, ti, "peer sent an invalid punch timestamp");
                        json_object_put(j);
                        return;
                    }
                    delay = ((int64_t)ts - (int64_t)local) + c->clock_delta;
                    if (delay < 0)
                        delay = 0;
                    if (delay > (int64_t)(3 * NS))
                        delay = (int64_t)(3 * NS);
                }
                /* The gateway's shared start instant, when it sent one, wins over
                 * both sides' independent guesses; never stack both delays together. */
                uint64_t wait_ns = t->lan ? 0 : punch_wait_ns(c, t);
                if (!t->lan && !t->udp_direct_port && wait_ns > 0 && delay > 0) {
                    if (t->transport == FASTP2P_TRANSPORT_QUIC && !strcmp(t->mode, "udppunch") &&
                        !t->udp_punch_role && wait_ns > 350 * MS)
                        wait_ns = 350 * MS;
                    delay = 0;
                }
                int fast_lan_xsub = t->lan && t->lan_cross_subnet &&
                                    fastp2p_env_enabled("FASTP2P_LAN_FAST_FAIL", 1);
                t->at = mono() + (t->udp_direct_port || t->lan ? 0 : (uint64_t)delay) + wait_ns;
                t->deadline = t->at + (t->lan
                                           ? (t->lan_cross_subnet ? (fast_lan_xsub ? 350 * MS : 1500 * MS)
                                                                  : 3 * NS)
                                           : 10 * NS);
                {
                    /* Say how long the punch waits and what the deadline is: a tunnel that
                     * sits in T_TIME until its deadline is indistinguishable from one that
                     * never got here without these two numbers. */
                    char when[200];
                    /* Milliseconds and never negative: the earlier wording divided
                     * nanoseconds by NS (so it printed seconds as "ms") and let an
                     * already-passed deadline underflow to 18446744073 ms. */
                    uint64_t before = mono();
                    snprintf(when, sizeof(when),
                             "punch scheduled for %s in %llu ms (delay %lld ms, deadline in %llu ms)",
                             t->peer, (unsigned long long)((t->at > before ? t->at - before : 0) / MS),
                             (long long)(delay / MS),
                             (unsigned long long)((t->deadline > before ? t->deadline - before : 0) / MS));
                    emit(c, FASTP2P_EVENT_TUNNEL, t->id, 0, when);
                }
                t->state = T_TIME;
            } else if (t->state == T_REPLY)
                close_tunnel(c, ti, "peer rejected connection or sent an invalid response");
        }
    } else if (main == 3 && sub == PUSH_SESSION) {
        uint64_t session = op_integer(j, "session");
        const char *peer = op_string(j, "peer"), *relay = op_string(j, "relay");
        const char *transport = op_string(j, "transport");
        uint8_t secret[FP_SESSION_SECRET];
        int ok = session && valid_node(peer) && sender == op_node_id(peer) &&
                 (!strcmp(transport, "tcp") || !strcmp(transport, "quic")) &&
                 !secret_from_hex(op_string(j, "secret"), secret);
        if (ok) {
            int quic = !transport || strcmp(transport, "tcp");
            session_receive(c, sender, peer, session, secret,
                            relay && *relay ? relay : NULL,
                            quic ? FASTP2P_TRANSPORT_QUIC : FASTP2P_TRANSPORT_TCP,
                            op_integer(j, "tunnelID"));
        } else {
            emit(c, FASTP2P_EVENT_ERROR, 0, FASTP2P_EINVAL, "invalid session key");
        }
        OPENSSL_cleanse(secret, sizeof(secret));
    } else if (main == 3 && sub == PUSH_SESSION_ACK) {
        uint64_t session = op_integer(j, "session");
        uint64_t tunnel_id = op_integer(j, "tunnelID");
        for (int i = 0; i < NT; ++i) {
            tunnel *t = &c->tunnels[i];
            if (t->state != T_ACTIVE || !t->session_owner || t->session != session)
                continue;
            uint64_t peer =
                t->relay_wait || t->relay_ready ? op_node_id(t->relay_peer) : t->peer_id;
            if (peer != sender || (!(t->relay_wait || t->relay_ready) &&
                                   (!tunnel_id || t->id != tunnel_id)))
                continue;
            t->key_acked = 1;
            session_ready(c, i);
        }
    } else if (main == 5 && sub == 1) {
        /* Relay offer for the rule that asked for one. */
        const char *relay = op_string(j, "relay");
        int ok_relay = relay && *relay && valid_node(relay);
        if (!ok_relay)
            emit(c, FASTP2P_EVENT_ERROR, 0, FASTP2P_EIO, "no relay node available");
        uint64_t now_m = mono();
        for (int i = 0; i < NA; ++i) {
            app *a = &c->apps[i];
            if (!a->used || !a->local || !a->relay_requested || a->synced)
                continue;
            a->relay_requested = 0;
            if (!ok_relay) {
                if (a->relay_empty_streak < 8u)
                    ++a->relay_empty_streak;
                unsigned shift = a->relay_empty_streak > 4u ? 4u : (a->relay_empty_streak - 1u);
                uint64_t backoff = (5ull << shift) * NS;
                if (backoff > 60 * NS)
                    backoff = 60 * NS;
                a->relay_cooldown_until = now_m + backoff;
                if (!c->force_relay) {
                    /* Recover out of the relay-only dead loop: restart direct P2P rounds
                     * (and allow SD-WAN TCP fallback on the resumed cycle). */
                    a->attempts = 0;
                    a->udp_direct_tried = 0;
                    a->udp_reverse6_retry = 0;
                    a->ipv4_retry = 0;
                    a->sdwan_tcp_fallback = 1;
                    a->retry = now_m + 3 * NS;
                } else {
                    a->retry = now_m + backoff;
                }
                continue;
            }
            a->relay_empty_streak = 0;
            a->relay_cooldown_until = 0;
            int ti = relay_tunnel(c, a, relay, a->peer, 1);
            if (ti < 0)
                continue;
            a->tunnel_index = ti;
            a->link_deadline = now_m + 20 * NS;
            a->relay_wanted = 0;
            start_punch(c, ti);
        }
    } else if (main == 7 && sub == 1) {
        const char *peer = op_string(j, "peerNode"), *lan = op_string(j, "lanIP");
        const char *canonical = op_string(j, "canonicalNode");
        if (valid_node(canonical)) {
            rename_peer(c, peer, canonical);
            peer = canonical;
        }
        op_addr gateway_ip;
        int has_gateway_ipv4 = !op_addr_from_text(&gateway_ip, op_string(j, "IPv4"), 0) &&
                               op_addr_family(&gateway_ip) == AF_INET;
        if (valid_node(peer) && has_gateway_ipv4)
            for (int i = 0; i < NT; ++i) {
                tunnel *t = &c->tunnels[i];
                if (t->state == T_TCP_CONNECT &&
                    (t->tcp_predict_role == TCP_PREDICT_OPEN || t->tcp_predict_role == TCP_PREDICT_PAIR) &&
                    !strcmp(t->peer, peer) && op_addr_equal(&gateway_ip, &t->peer_addr))
                    t->tcp_peer_ip_verified = 1;
            }
        /* SPEC: the gateway's 7/1 answer carries the family bitmap and the
         * parallel v6 levels. It has no separate v6 LAN column; `IPv6` is the
         * address observed for the peer, so it is used as the v6 LAN endpoint
         * only when it is a private (ULA) address. A global v6 is a public
         * mapping and is handled by the normal v6 punch path instead. */
        const char *lan6 = op_string(j, "lanIP6");
        if (!lan6 || !*lan6) {
            const char *observed = op_string(j, "IPv6");
            op_addr check;
            if (observed && *observed && !op_addr_from_text(&check, observed, 0) &&
                op_family_index(op_addr_family(&check)) == OP_FAM_V6 &&
                op_addr_private(&check))
                lan6 = observed;
        }
        if (valid_node(peer)) {
            app_learn_pre_relay(c, peer, j, -1);
            for (int i = 0; i < NA; ++i)
                if (c->apps[i].used && !strcmp(c->apps[i].peer, peer)) {
                    c->apps[i].peer_observed_ipv4 = has_gateway_ipv4 ? observed_ipv4(&gateway_ip) : 0;
                    address_text_out(c->apps[i].peer_lan, lan, OP_FAM_V4);
                    address_text_out(c->apps[i].peer_lan6, lan6, OP_FAM_V6);
                    int was_waiting = (c->apps[i].peer_lookup_state == 1);
                    c->apps[i].peer_lookup_state = 2;
                    c->apps[i].peer_lookup_deadline = 0;
                    if (was_waiting && c->apps[i].tunnel_index < 0)
                        c->apps[i].retry = mono();
                }
        }
    } else if (main == 3 && sub == 21 && c->login_ok)
        rename_peer(c, op_string(j, "oldName"), op_string(j, "name"));
    else if (main == 3 && sub == 7)
        report_apps(c);
    else if (main == 3 && sub == 16) {
        /* RULE_SYNC: the gateway is the source of truth. Drop every local rule
         * first, then rebuild exactly the enabled set it persisted. */
        json_object *rules = op_get(j, "Rules");
        for (int i = 0; i < NA; ++i)
            if (c->apps[i].used && c->apps[i].local && !c->apps[i].sdwan)
                remove_rule(c, i);
        if (rules && json_object_is_type(rules, json_type_array))
            for (size_t k = 0; k < json_object_array_length(rules); ++k) {
                json_object *rule = json_object_array_get_idx(rules, k);
                if (json_object_is_type(rule, json_type_object))
                    apply_rule(c, rule);
            }
    } else if (main == 3 && sub == 17) {
        /* RULE_REMOVE: a rule was disabled, deleted, or had its key changed. */
        const char *protocol = op_string(j, "protocol");
        uint64_t port = op_integer(j, "srcPort");
        for (int i = 0; i < NA; ++i)
            if (c->apps[i].used && c->apps[i].local && c->apps[i].port == port &&
                rule_protocol(c, i, protocol)) {
                remove_rule(c, i);
                break;
            }
    } else if (main == 3 && sub == 19) {
        json_object *fields=op_get(j,"fields");uint64_t revision=op_integer(j,"revision");
        int result=FASTP2P_EINVAL;
        if(c->login_ok && c->report_ok && revision && json_object_is_type(fields,json_type_object) && c->config_handler) {
            c->in_callback=1;
            result=c->config_handler(json_object_to_json_string_ext(fields,JSON_C_TO_STRING_PLAIN),revision,c->config_user);
            c->in_callback=0;
        }
        json_object *ack=json_object_new_object();
        json_object_object_add(ack,"revision",json_object_new_uint64(revision));
        json_object_object_add(ack,"error",json_object_new_int(result<0));
        json_object_object_add(ack,"state",json_object_new_string(fp_config_ack_state(result)));
        {
            /* What goes back to the gateway is this acknowledgement and nothing else: it names
             * the revision and the outcome, so an oversized configuration cannot inflate the
             * reply - the line says so with a number instead of an assumption. */
            const char *text = json_object_to_json_string_ext(ack, JSON_C_TO_STRING_PLAIN);
            char note[128];
            snprintf(note, sizeof(note), "config: reported revision=%llu bytes=%llu",
                     (unsigned long long)revision,
                     (unsigned long long)(text ? strlen(text) : 0));
            ws_json(c,6,8,ack);json_object_put(ack);
            fp_client_event(c, note);
        }
        if(result<0){
            /* The handler's reason lives in the CLI layer, so publish the code and the
             * revision: EINVAL means the payload was refused, EIO that it could not be
             * written, and the revision says whether the gateway retried the same one. */
            char message[192];
            snprintf(message,sizeof(message),
                     "gateway configuration rejected or could not be saved (code %d, revision %llu, login=%d report=%d handler=%d)",
                     result,(unsigned long long)revision,(int)(c->login_ok!=0),(int)(c->report_ok!=0),(int)(c->config_handler!=NULL));
            emit(c,FASTP2P_EVENT_ERROR,revision,result,message);
        }
    } else if (main == 3 && sub == 18) {
        /* UPDATE: the operator asked for this node to be upgraded. Download,
         * verify, then hand over to the new build. */
        const char *url = op_string(j, "url"), *sha = op_string(j, "sha256");
        const char *version = op_string(j, "version");
        uint64_t size = op_integer(j, "size"), upgrade = op_integer(j, "upgradeId");
        const char *failure = NULL;
        if (c->stopping || c->upgrade_stop_at) {
            failure = "an update is already pending";
        } else if (!*url || strlen(sha) != 64) {
            failure = "invalid upgrade order";
            emit(c, FASTP2P_EVENT_ERROR, 0, FASTP2P_EINVAL, "invalid upgrade order");
        } else {
            char staged[4200], error[256], message[192];
            snprintf(staged, sizeof(staged), "%s", "");
            snprintf(message, sizeof(message), "downloading build %s", *version ? version : "update");
            emit(c, FASTP2P_EVENT_STATE, 0, 0, message);
            if (fp_update_stage_path(staged, sizeof(staged))) {
                failure = "cannot prepare the download directory";
                emit(c, FASTP2P_EVENT_ERROR, 0, FASTP2P_EIO, failure);
            } else if (fp_update_download(url, c->ca, c->ca_pem, c->tls_host ? c->resolve : NULL,
                                          staged, sha, size, error, sizeof(error))) {
                emit(c, FASTP2P_EVENT_ERROR, 0, FASTP2P_EIO, error);
                failure = "cannot download or verify the update package";
                fp_update_discard(staged);
#ifdef __ANDROID__
            } else {
                /* Hand the verified APK to the Android install flow. */
                char ready[4300];
                snprintf(ready, sizeof(ready), "update-ready:%s", staged);
                emit(c, FASTP2P_EVENT_STATE, 0, 0, ready);
            }
#else
            } else if (fp_update_apply(staged, error, sizeof(error))) {
                fp_update_discard(staged);
                emit(c, FASTP2P_EVENT_ERROR, 0, FASTP2P_EIO, error);
                failure = c->error;
            } else {
                emit(c, FASTP2P_EVENT_STATE, 0, 0, "installing the new build");
                /* Ask for a normal stop: the run loop then reports a clean exit,
                 * so a Windows service manager does not treat it as a failure and
                 * race the updater by restarting the old image. */
                c->upgrade_stop_at = mono() + 500 * MS;
            }
#endif
        }
        if (upgrade) {
            json_object *result = json_object_new_object();
            op_ju(result, "upgradeId", upgrade);
            op_js(result, "state", failure ? "failed" : "accepted");
            if (failure)
                op_js(result, "detail", failure);
            ws_json(c, 6, 10, result);
            json_object_put(result);
        }
    } else if (main == 3 && sub == 9) {
        apply_rule(c, j);
    }
    json_object_put(j);
}

/* Seal one application frame into the tunnel.  Every frame that carries
 * application data or application control is authenticated and encrypted with
 * the session keys, so a relay hop only ever sees opaque bytes. */
static int tseal(fastp2p_client *c, tunnel *t, uint16_t sub, const void *data, size_t len) {
    uint8_t buffer[8 + 4096 + 256 + 2 * FP_TAG + 8];
    size_t written = 0;
    (void)c;
    if (!t->keyed || len > sizeof(buffer) - 32)
        return -1;
    if (fp_seal(&t->crypto, sub, 0, data, len, buffer, sizeof(buffer), &written))
        return -1;
    return tframe(t, sub, buffer, written);
}
/* The overlay can look healthy - TUN up, routes installed, "peer attached" - while
 * every packet dies inside the client. These counters are the only way to tell which
 * stage dropped it, and they stay silent unless something is actually lost. */
static void sdwan_note_drop(fastp2p_client *c, const char *why) {
    uint64_t now = mono();
    if (c->sdwan_drop_at && now < c->sdwan_drop_at)
        return;
    c->sdwan_drop_at = now + 30 * NS;
    char note[160];
    snprintf(note, sizeof(note), "sdwan: dropping packets (%s)", why);
    emit(c, FASTP2P_EVENT_ERROR, 0, 0, note);
    fprintf(stderr, "sdwan data path: %s\n", why);
}

static void sdwan_send(fastp2p_client *c, int owner, uint8_t *frame_headroom, uint8_t *packet,
                       size_t length) {
    fp_sdwan *state = c->sdwan;
    if (fastp2p_env_enabled("FASTP2P_SDWAN_MSS_CLAMP", 1))
        fp_sdwan_clamp_tcp_mss(packet, length, FP_SDWAN_MTU - 40);
    if (state->central && state->center_index != FP_SDWAN_LOCAL)
        owner = state->center_index;
    if (owner < 0 || state->peers[owner].app_index < 0) {
        ++state->drop_route;
        sdwan_note_drop(c, "no route or rule slot for the destination peer");
        return;
    }
    const app *a = &c->apps[state->peers[owner].app_index];
    if (a->synced && a->tunnel_index >= 0 && tunnel_ready(&c->tunnels[a->tunnel_index])) {
        tunnel *t = &c->tunnels[a->tunnel_index];
        if (t->quic && t->relay_link < 0 && !t->relay_wait && length <= FP_SDWAN_MTU &&
            fastp2p_env_enabled("FASTP2P_SDWAN_DATAGRAM", 1) &&
            opq_max_datagram(t->quic) >= length + 4u) {
            if (frame_headroom && frame_headroom + 4 == packet) {
                op_put16(frame_headroom, 4);
                op_put16(frame_headroom + 2, TUN_SDWAN_IPV4);
                if (!opq_write_datagram(t->quic, frame_headroom, length + 4u)) {
                    c->tunnel_dirty_tx = 1;
                    ++state->tx_packets;
                    return;
                }
            } else {
                uint8_t dgram[4 + FP_SDWAN_MTU];
                op_put16(dgram, 4);
                op_put16(dgram + 2, TUN_SDWAN_IPV4);
                memcpy(dgram + 4, packet, length);
                if (!opq_write_datagram(t->quic, dgram, length + 4u)) {
                    c->tunnel_dirty_tx = 1;
                    ++state->tx_packets;
                    return;
                }
            }
        }
        if (!tseal(c, t, TUN_SDWAN_IPV4, packet, length)) {
            c->tunnel_dirty_tx = 1;
            ++state->tx_packets;
        } else {
            ++state->drop_link;
        }
        return;
    }
    ++state->drop_link;
    {
        char why[96];
        snprintf(why, sizeof(why), "link to %s is not ready (synced=%d tunnel=%d)",
                 a->peer, a->synced, a->tunnel_index);
        sdwan_note_drop(c, why);
    }
}

static void sdwan_receive(fastp2p_client *c, const tunnel *t, uint8_t *frame_headroom,
                          uint8_t *packet, size_t length) {
    fp_sdwan *state = c->sdwan;
    uint32_t source, destination;
    if (fp_sdwan_ipv4(packet, length, &source, &destination)) {
        ++state->drop_parse;
        return;
    }
    int from = fp_sdwan_owner(state, source), to = fp_sdwan_owner(state, destination);
    if (from < 0 || to == FP_SDWAN_NO_ROUTE) {
        ++state->drop_route;
        sdwan_note_drop(c, "received a packet from an unknown overlay source");
        return;
    }
    int hub = state->central && state->center_index == FP_SDWAN_LOCAL;
    int incoming = state->central && !hub ? state->center_index : from;
    const char *peer = t->relay_wait ? t->relay_peer : t->peer;
    if (incoming < 0 || state->peers[incoming].app_index < 0 ||
        strcmp(peer, c->apps[state->peers[incoming].app_index].peer)) {
        ++state->drop_route;
        sdwan_note_drop(c, "received a packet on a link that is not its route");
        return;
    }
    ++state->rx_from_peer;
    if (to == FP_SDWAN_LOCAL) {
        ++state->rx_packets;
        if (fastp2p_env_enabled("FASTP2P_SDWAN_MSS_CLAMP", 1))
            fp_sdwan_clamp_tcp_mss(packet, length, FP_SDWAN_MTU - 40);
        fp_sdwan_write(state, packet, length);
        return;
    }
    if (!hub || from == to || packet[8] <= 1)
        return;
    --packet[8];
    /* Route between authenticated branches without passing through the host's IP stack. */
    packet[10] = packet[11] = 0;
    unsigned sum = 0;
    for (unsigned i = 0; i < (unsigned)(packet[0] & 15) * 4; i += 2)
        sum += ((unsigned)packet[i] << 8) | packet[i + 1];
    while (sum >> 16)
        sum = (sum & 0xffff) + (sum >> 16);
    packet[10] = (uint8_t)(~sum >> 8);
    packet[11] = (uint8_t)~sum;
    sdwan_send(c, to, frame_headroom, packet, length);
}

/* Returns 0 on success, 1 when the frame is a duplicate and must be ignored,
 * and -1 when the tunnel must be closed. */
static int topen(fastp2p_client *c, int ti, uint16_t sub, const uint8_t *data, size_t len,
                 uint8_t *out, size_t capacity, size_t *written) {
    tunnel *t = &c->tunnels[ti];
    if (!t->keyed) {
        close_tunnel(c, ti, "peer sent application data before the session was ready");
        return -1;
    }
    int rv = fp_open(&t->crypto, sub, 0, data, len, out, capacity, written);
    if (rv == -1)
        return 1;
    /* Sealed frames only: a keepalive is plaintext, so this timestamp really means
     * the rule was carrying traffic, which is what decides an idle re-punch. */
    t->last_payload = mono();
    /* Traffic from the peer proves it still uses this tunnel. */
    t->released = 0;
    if (rv) {
        if (getenv("FP_DEBUG_KEYS"))
            fprintf(stderr, "auth fail ti=%d sub=%u len=%zu rxmax=%llu\n", ti, sub, len,
                    (unsigned long long)t->crypto.rx_max);
        close_tunnel(c, ti, "tunnel authentication failed");
        return -1;
    }
    return 0;
}
/* Relay side: pair two tunnels that joined with the same session. */
static void relay_receive(fastp2p_client *c, int ti, const uint8_t *data, size_t len) {
    tunnel *t = &c->tunnels[ti];
    if (len != 32 || t->relay_link >= 0) {
        close_tunnel(c, ti, "invalid relay join");
        return;
    }
    uint64_t session = op_u64(data), peer = op_u64(data + 8);
    uint8_t proof[16];
    fp_join_proof(c->token, session, peer, proof);
    if (!fp_equal(proof, data + 16, 16) || peer == t->peer_id) {
        emit(c, FASTP2P_EVENT_ERROR, t->id, FASTP2P_EINVAL, "relay join rejected");
        close_tunnel(c, ti, "relay join rejected");
        return;
    }
    int link = -1;
    for (int i = 0; i < NRL; ++i)
        if (c->relays[i].used && c->relays[i].session == session) {
            link = i;
            break;
        }
    if (link < 0) {
        /* Cap how many sessions this node relays.  A client that also runs its
         * own applications has one event loop, and past this point its own
         * tunnels start missing heartbeats.  Refusing the join makes the
         * endpoint exclude this node and ask for a different relay. */
        int active = 0;
        for (int i = 0; i < NRL; ++i)
            if (c->relays[i].used)
                ++active;
        if (active >= RELAY_SESSION_LIMIT) {
            emit(c, FASTP2P_EVENT_ERROR, t->id, FASTP2P_ELIMIT, "relay busy");
            close_tunnel(c, ti, "relay busy");
            return;
        }
        for (int i = 0; i < NRL; ++i)
            if (!c->relays[i].used) {
                link = i;
                break;
            }
    }
    if (link < 0) {
        close_tunnel(c, ti, "relay table full");
        return;
    }
    relay_link *r = &c->relays[link];
    if (!r->used) {
        memset(r, 0, sizeof(*r));
        r->used = 1;
        r->session = session;
        r->ta = r->tb = -1;
        r->deadline = mono() + 30 * NS;
    }
    if (r->ta < 0) {
        r->ta = ti;
        r->peer_a = t->peer_id;
    } else if (r->tb < 0) {
        r->tb = ti;
        r->peer_b = t->peer_id;
    } else {
        close_tunnel(c, ti, "relay session already paired");
        return;
    }
    t->relay_link = link;
    if (r->ta >= 0 && r->tb >= 0) {
        tunnel *a = &c->tunnels[r->ta], *b = &c->tunnels[r->tb];
        uint8_t frame[8];
        a->relay_ready = b->relay_ready = 1;
        op_put64(frame, session);
        tframe(a, TUN_RELAY_READY, frame, sizeof(frame));
        tframe(b, TUN_RELAY_READY, frame, sizeof(frame));
        emit(c, FASTP2P_EVENT_TUNNEL, t->id, 0, "relay session paired");
    }
}
static void tunnel_message(fastp2p_client *c, int ti, uint16_t sub, const uint8_t *data,
                           size_t len) {
    tunnel *t = &c->tunnels[ti];
    t->last_rx = mono();
    if (t->state == T_HANDSHAKE || t->state == T_QUIC) {
        /* A hello means the peer's socket is live in both directions, whichever side
         * we were told we are: during a punch both ends dial, so both can be the one
         * that receives it. Requiring the server role here left the two ends each
         * waiting for the other's acknowledgement and tearing the tunnel down with
         * "invalid tunnel handshake". */
        if (sub == TUN_HELLO && len == 8 && op_u64(data) == t->id) {
            tframe(t, TUN_HELLO_ACK, data, len);
            if (t->udp_direct_port)
                emit(c, FASTP2P_EVENT_TUNNEL, t->id, 0, "UDP peer listener accepted connection");
            tunnel_active(c, ti);
        } else if (sub == TUN_HELLO_ACK && len == 8 && op_u64(data) == t->id) {
            if (t->udp_direct_port)
                emit(c, FASTP2P_EVENT_TUNNEL, t->id, 0, "UDP peer listener connected");
            tunnel_active(c, ti);
        } else if (sub == 4 && len == 8 && op_u64(data) == t->id) {
            /* An older build confirmed a completed dial with this frame. It names
             * this tunnel and nothing else, so it can arrive just after the socket
             * is adopted; ignoring it keeps a mixed-version pair from tearing the
             * tunnel down over a frame that carries no state this side still needs. */
        } else
            close_tunnel(c, ti, "invalid tunnel handshake");
        return;
    }
    if (t->state != T_ACTIVE)
        return;
    if (sub == TUN_RELAY_JOIN) {
        relay_receive(c, ti, data, len);
        return;
    }
    if (sub == TUN_RELAY_READY) {
        if (!t->relay_wait || t->relay_link >= 0 || len != 8 || op_u64(data) != t->session) {
            close_tunnel(c, ti, "invalid relay ready");
            return;
        }
        t->relay_ready = 1;
        if (!t->session_owner)
            push_session_ack(c, t->relay_peer, t->session, 0);
        session_ready(c, ti);
        return;
    }
    if (sub == TUN_CERT_BIND) {
        uint8_t digest[32], own[32];
        size_t n = 0;
        if (topen(c, ti, sub, data, len, digest, sizeof(digest), &n) || n != 32)
            return;
        if (opq_identity_digest(own) || !fp_equal(own, digest, sizeof(digest))) {
            close_tunnel(c, ti, "peer saw a different QUIC certificate");
            return;
        }
        t->cert_checked = 1;
        session_ready(c, ti);
        return;
    }
    if (sub == TUN_KEEPALIVE) {
        uint8_t id[8];
        op_put64(id, c->node_id);
        tframe(t, TUN_KEEPALIVE_ACK, id, sizeof(id));
        return;
    }
    if (sub == TUN_KEEPALIVE_ACK)
        return;
    if (sub == TUN_RELEASE && len == 8 && op_u64(data) == t->id) {
        /* A peer that detached its own rules asks whether this side still uses
         * the tunnel. Confirm only when nothing here references it, so the peer
         * can reclaim it without cutting a stream that is still in use. A relay
         * hop never answers: the session belongs to the two endpoints. */
        if (!tunnel_has_users(c, ti) && t->relay_link < 0) {
            uint8_t id[8];
            op_put64(id, t->id);
            tframe(t, TUN_RELEASE_ACK, id, sizeof(id));
        }
        return;
    }
    if (sub == TUN_RELEASE_ACK && len == 8 && op_u64(data) == t->id) {
        t->released = 1;
        return;
    }
    /* A plaintext hello or acknowledgement can land after this side is already
     * active: during a punch both ends answer the peer's hello, so the second
     * answer arrives once the tunnel is up. It carries only the tunnel id and is
     * never sealed, so opening it as data would fail the session. */
    if ((sub == TUN_HELLO || sub == TUN_HELLO_ACK) && len == 8 && op_u64(data) == t->id)
        return;
    /* Acting as a relay hop: pass application frames through untouched. */
    if (t->relay_link >= 0 && t->relay_ready) {
        if (sub != TUN_OPEN && sub != TUN_OPEN_ACK && sub != TUN_CLOSE &&
            sub != TUN_DATA && sub != TUN_SDWAN_IPV4)
            return;
        relay_link *r = &c->relays[t->relay_link];
        int other = r->ta == ti ? r->tb : r->ta;
        if (other < 0 || other >= NT || c->tunnels[other].state != T_ACTIVE ||
            tframe(&c->tunnels[other], sub, data, len))
            close_tunnel(c, ti, "relay forwarding failed");
        else
            c->tunnel_dirty_tx = 1;
        return;
    }
    if (sub == TUN_SDWAN_IPV4 && (!fp_sdwan_active(c->sdwan) || !tunnel_ready(t)))
        return;
    uint8_t plain[4096 + 256];
    size_t n = 0;
    int rv = topen(c, ti, sub, data, len, plain, sizeof(plain), &n);
    if (rv)
        return;
    if (sub == TUN_SDWAN_IPV4) {
        sdwan_receive(c, t, NULL, plain, n);
        return;
    }
    if (sub == TUN_DATA) {
        if (n < 8)
            return;
        uint64_t id = op_u64(plain);
        for (int i = 0; i < NO; ++i) {
            overlay *o = &c->overlays[i];
            if (!o->used || o->id != id || o->tunnel_index != ti)
                continue;
            const uint8_t *payload = plain + 8;
            size_t length = n - 8;
            o->activity = mono();
            if (o->socks_parent) {
                socks_udp_reply(c, i, payload, length);
            } else if (o->udp) {
                op_ssize sent =
                    o->local_udp ? op_sendto(o->fd, payload, length, MSG_DONTWAIT,
                                             &o->source.u.sa, o->source.len)
                                 : op_send(o->fd, payload, length, MSG_DONTWAIT | MSG_NOSIGNAL);
                if (sent != (op_ssize)length)
                    close_overlay(c, i, 1);
            } else if (o->peer_eof || op_buffer_add(&o->tx, payload, length, OP_QUEUE_LIMIT)) {
                close_overlay(c, i, 1);
            } else {
                c->overlay_dirty_tx = 1;
            }
            return;
        }
        return;
    }
    json_object *j = op_json(plain, n);
    if (!j)
        return;
    uint64_t id = op_integer(j, "id");
    if (sub == TUN_CLOSE) {
        for (int i = 0; i < NO; ++i)
            if (c->overlays[i].used && c->overlays[i].id == id &&
                c->overlays[i].tunnel_index == ti) {
                overlay *o = &c->overlays[i];
                if (o->socks_state == S_ACK) {
                    socks_failure(c, i, 5);
                    continue;
                }
                if (!o->udp && op_integer(j, "writeEOF") == 1) {
                    /* EOF is directional. Deliver all earlier DATA before
                     * shutdown(SHUT_WR), while continuing to forward replies. */
                    o->peer_eof = 1;
                    o->activity = mono();
                    continue;
                }
                if (!o->udp && op_buffer_size(&o->tx)) {
                    /* A disconnect can follow the final data frame in the same
                     * read. Preserve those bytes until the local TCP write drains. */
                    o->peer_closed = 1;
                    o->waiting = 0;
                    o->deadline = mono() + 30 * NS;
                } else
                    close_overlay(c, i, 0);
            }
    } else if (sub == TUN_OPEN_ACK) {
        for (int i = 0; i < NO; ++i)
            if (c->overlays[i].used && c->overlays[i].id == id &&
                c->overlays[i].tunnel_index == ti) {
                overlay *o = &c->overlays[i];
                int socks = o->app_index >= 0 && c->apps[o->app_index].socks;
                if (socks)
                    socks_acknowledged(c, i, j);
                else
                    o->waiting = 0;
                break;
            }
    } else if (sub == TUN_OPEN) {
        const char *proto = op_string(j, "protocol"), *host = op_string(j, "dstIP");
        uint64_t port = op_integer(j, "dstPort");
        int duplicate = 0;
        for (int i = 0; i < NO; ++i)
            if (c->overlays[i].used && c->overlays[i].id == id && c->overlays[i].tunnel_index == ti)
                duplicate = 1;
        if (!duplicate && id && port > 0 && port <= 65535 && host && strlen(host) < 256 &&
            (!strcmp(proto, "tcp") || !strcmp(proto, "udp"))) {
            op_addr peer;
            int oi = overlay_slot(c);
            if (oi >= 0) {
                overlay *o = &c->overlays[oi];
                o->id = id;
                o->app_index = -1;
                o->tunnel_index = ti;
                o->udp = !strcmp(proto, "udp");
                o->socks_exit = op_integer(j, "socks5") == 1;
                /* SPEC: a v6/domain destination resolves through the same
                 * helper as everything else and the exit socket binds the
                 * destination's own family. v4 keeps the historical any-address
                 * bind. */
                if (resolve_any(host, (uint16_t)port, &peer)) {
                    overlay_ack(c, oi, 4);
                    close_overlay(c, oi, 0);
                    json_object_put(j);
                    return;
                }
                o->source = peer;
                int family = op_family_index(op_addr_family(&peer));
                if ((o->fd = socket_bound(o->udp, family == OP_FAM_V6 ? "::" : NULL, 0, 0)) < 0 ||
                    (op_connect(o->fd, &peer.u.sa, peer.len) && errno != EINPROGRESS)) {
                    overlay_ack(c, oi, 5);
                    close_overlay(c, oi, 1);
                } else if (o->udp) {
                    o->connected = 1;
                    overlay_ack(c, oi, 0);
                }
            }
        }
    }
    json_object_put(j);
}
static void read_tunnel_frames(fastp2p_client *c, int ti) {
    tunnel *t = &c->tunnels[ti];
    for (int i = 0; i < 64 && t->state; ++i) {
        uint16_t main, sub;
        uint8_t *body = NULL;
        size_t len;
        int rv = op_frame_take(&t->rx, &main, &sub, &body, &len);
        if (rv < 0) {
            close_tunnel(c, ti, "invalid or oversized peer frame");
            break;
        }
        if (!rv)
            break;
        if (main == 4)
            tunnel_message(c, ti, sub, body, len);
        free(body);
    }
}
/* A multi-IP carrier NAT (CGNAT) can originate the peer's TCP punch SYN from any
 * address in the pool it measured, not only the single IP the gateway observed. */
static int tcp_peer_addr_matches(const tunnel *t, const op_addr *from) {
    if (t->lan && op_addr_private(from))
        return 1;
    op_addr expected;
    memset(&expected, 0, sizeof(expected));
    if (!op_addr_from_text(&expected, t->ip, 0) && peer_host_matches(from, &expected))
        return 1;
    for (unsigned i = 0; i < t->peer_pool_addr_count; ++i)
        if (same_host(from, &t->peer_pool_addrs[i]))
            return 1;
    return 0;
}
static void accept_punch(fastp2p_client *c, int ti) {
    tunnel *t = &c->tunnels[ti];
    if (t->listen_fd < 0 || (t->state != T_TCP_CONNECT && t->state != T_HANDSHAKE))
        return;
    op_addr peer;
    memset(&peer, 0, sizeof(peer));
    peer.len = (op_socklen)sizeof(peer.u.storage);
    op_socket fd = op_accept(t->listen_fd, &peer.u.sa, &peer.len);
    if (fd < 0)
        return;
    op_addr_normalize(&peer);
    note_inbound(c, &peer, "punch listener");
    /* Connect-back: accept from the peer's advertised host/pool whatever the port;
     * the tunnel id and session secret reject impostors. */
    int from_peer = tcp_peer_addr_matches(t, &peer);
    if (from_peer)
        blade_affinity_note(c, t->peer_id, &peer, mono());
    if (!from_peer && !t->inbound_logged) {
        /* A SYN from an address we did not expect is still evidence the hole is open; a rejected one names the
         * address the peer really uses, which may differ from the address it published. */
        char note[200], text[OP_ADDR_TEXT];
        op_addr_text(&peer, text, sizeof(text));
        t->inbound_logged = 1;
        snprintf(note, sizeof(note), "inbound punch SYN from %s:%u (peer %s:%u) %s",
                 text, (unsigned)op_addr_port(&peer), t->ip, (unsigned)t->remote_port,
                 from_peer ? "accepted" : "rejected");
        emit(c, FASTP2P_EVENT_TUNNEL, t->id, 0, note);
    }
    if (from_peer && t->remote_port && op_addr_port(&peer) != t->remote_port) {
        if (!t->inbound_logged) {
            char note[160], text[OP_ADDR_TEXT];
            op_addr_text(&peer, text, sizeof(text));
            t->inbound_logged = 1;
            snprintf(note, sizeof(note), "inbound punch SYN from %s:%u (advertised %s:%u); answering it",
                     text, (unsigned)op_addr_port(&peer), t->ip, (unsigned)t->remote_port);
            emit(c, FASTP2P_EVENT_TUNNEL, t->id, 0, note);
        }
    }
    if (t->tcp_predict_role == TCP_PREDICT_OPEN || t->tcp_predict_role == TCP_PREDICT_PAIR) {
        if (from_peer) {
            tcp_candidate_connected(t, fd, mono());
            return;
        }
        op_close(fd);
        return;
    }
    if (!from_peer) {
        op_close(fd);
        return;
    }
    if (!t->server && t->state == T_TCP_CONNECT) {
        if (t->fd >= 0)
            op_close(t->fd);
        tcp_spray_close(c, t);
        tcp_array_close(c, t);
        t->fd = fd;
        t->state = T_HANDSHAKE;
        op_close(t->listen_fd);
        t->listen_fd = -1;
        uint8_t id[8];
        op_put64(id, t->id);
        tframe(t, 2, id, 8);
    } else if (t->server && t->alternate_fd < 0) {
        t->alternate_fd = fd;
        t->alternate_deadline = mono() + 3 * NS;
    } else
        op_close(fd);
}
static void read_alternate(fastp2p_client *c, int ti) {
    tunnel *t = &c->tunnels[ti];
    if (t->alternate_fd < 0)
        return;
    int bad = read_socket(t->alternate_fd, &t->alternate_rx, 4096);
    uint16_t main, sub;
    uint8_t *body = NULL;
    size_t len;
    int rv = bad ? 0 : op_frame_take(&t->alternate_rx, &main, &sub, &body, &len);
    /* The dialler announces itself with the hello (2/0); a confirming peer uses 4/2.
     * Both identify the same tunnel the same way, and either one proves this
     * accepted socket is the punched connection and not a stray probe. Waiting only
     * for 4/2 left every simultaneous open with a live socket that the handshake
     * never adopted, so the tunnel died on the first missing heartbeat. */
    int announce = (main == 4 && sub == 2) || (main == 2 && sub == 0);
    if (rv > 0 && announce && len == 8 && op_u64(body) == t->id) {
        if (t->fd >= 0)
            op_close(t->fd);
        t->fd = t->alternate_fd;
        t->alternate_fd = -1;
        t->alternate_deadline = 0;
        op_buffer_clear(&t->rx);
        t->rx = t->alternate_rx;
        memset(&t->alternate_rx, 0, sizeof(t->alternate_rx));
        tframe(t, 3, body, len);
        tunnel_active(c, ti);
    } else if (bad || rv || (t->alternate_deadline && mono() >= t->alternate_deadline)) {
        op_close(t->alternate_fd);
        t->alternate_fd = -1;
        t->alternate_deadline = 0;
        op_buffer_clear(&t->alternate_rx);
    }
    free(body);
}
static void tick_tcp_direct(fastp2p_client *c, int ti, uint64_t now) {
    tunnel *t = &c->tunnels[ti];
    if (now < t->tcp_attempt_deadline) {
        if (t->state == T_TCP_DIRECT_CONNECT) {
            int ready = connect_ready(t->fd);
            if (!ready)
                return;
            if (ready > 0) {
                uint8_t id[8];
                op_put64(id, t->id);
                if (!tframe(t, 2, id, sizeof(id)))
                    t->state = T_TCP_DIRECT_ACK;
            }
        }
        if (t->state == T_TCP_DIRECT_ACK && !flush(t->fd, &t->tx) &&
            !read_socket(t->fd, &t->rx, 4096)) {
            uint16_t main, sub;
            uint8_t *body = NULL;
            size_t length;
            int frame = op_frame_take(&t->rx, &main, &sub, &body, &length);
            if (!frame)
                return;
            int acknowledged = frame > 0 && main == 4 && sub == 3 && length == 8 &&
                               op_u64(body) == t->id;
            free(body);
            if (acknowledged) {
                emit(c, FASTP2P_EVENT_TUNNEL, t->id, 0, "TCP peer listener connected");
                tunnel_active(c, ti);
                return;
            }
        }
    }
    op_close(t->fd);
    t->fd = -1;
    op_buffer_clear(&t->rx);
    op_buffer_clear(&t->tx);
    start_underlay(c, ti);
}

static void send_udp_centered(op_socket fd, op_addr peer, json_object *message,
                              uint16_t base, uint16_t count, int closest_first) {
    uint16_t low, high;
    if (!sym_split_window(base, count, &low, &high))
        return;
    if (closest_first) {
        /* The receiver's extra sockets cover the first few new mappings
         * we allocate. Try the closest destinations before the edges. */
        for (int offset = 1; offset <= count / 2; ++offset) {
            int ports[] = {base + offset, base - offset};
            for (unsigned i = 0; i < 2; ++i) {
                if (ports[i] < low || ports[i] > high)
                    continue;
                op_addr_set_port(&peer, (uint16_t)ports[i]);
                udp_packet(fd, &peer, 4, 0, message);
            }
        }
        return;
    }
    for (uint32_t port = low; port <= high; ++port) {
        if (port == base)
            continue;
        op_addr_set_port(&peer, (uint16_t)port);
        udp_packet(fd, &peer, 4, 0, message);
    }
}

static uint16_t udp_cross_shifted_base(const tunnel *t, unsigned pass, uint16_t half,
                                       uint64_t now) {
    if (!t || !t->sym_base)
        return 0;
    int dir = t->sym_up ? 1 : -1;
    double elapsed_s = (t->peer_udp_learned_at && now > t->peer_udp_learned_at)
                           ? (double)(now - t->peer_udp_learned_at) / (double)NS
                           : 0.0;
    if (elapsed_s > 5.0)
        elapsed_s = 5.0;
    int32_t rate_shift = (int32_t)((double)t->peer_udp_rate * elapsed_s + 0.5);
    int32_t pass_shift = (int32_t)(pass * (unsigned)(half * 2u));
    return udp_port_half_wrap_add(t->sym_base, dir * (rate_shift + pass_shift));
}

static unsigned udp_cross_sym_ports(uint16_t base, int up, int reverse, uint16_t half,
                                    uint16_t *out, unsigned cap) {
    if (!base || !out || cap < 4)
        return 0;
    unsigned h = half & ~1u;
    if (h * 2u > cap)
        h = (cap / 2u) & ~1u;
    if (!h)
        return 0;
    int dir = up ? 1 : -1;
    unsigned n = 0;
    if (!reverse) {
        for (unsigned i = 1; i <= h * 2u && n < cap; ++i)
            out[n++] = udp_port_half_wrap_add(base, dir * (int32_t)i);
    } else {
        for (unsigned j = 1; j <= h && n < cap; ++j)
            out[n++] = udp_port_half_wrap_add(base, dir * (int32_t)(h + 1u - j));
        for (unsigned j = h + 1u; j <= h * 2u && n < cap; ++j)
            out[n++] = udp_port_half_wrap_add(base, dir * (int32_t)(3u * h + 2u - j));
    }
    return n;
}
static void send_udp_punch_window_pass(const tunnel *t, op_socket fd, op_addr peer,
                                       json_object *message, uint16_t count,
                                       unsigned pass, uint64_t now) {
    if (t->sym_split) {
        int closest_first = t->udp_punch_role == UDP_PUNCH_SEND;
        if (t->sym_alt_base && t->family == OP_FAM_V4 && count >= 4) {
            /* Reserve part of the existing burst for the second window. Its
             * centre also counts against the budget. */
            uint16_t alternate_count = (uint16_t)((count / 2) & ~1u);
            op_addr_set_port(&peer, t->sym_alt_base);
            udp_packet(fd, &peer, 4, 0, message);
            send_udp_centered(fd, peer, message, t->sym_alt_base, (uint16_t)(alternate_count - 2),
                              closest_first);
            count = (uint16_t)(count - alternate_count);
        }
        send_udp_centered(fd, peer, message, t->sym_base, count, closest_first);
        return;
    }
    if (t->udp_punch_kind == 1 && t->udp_peer_kind == 1 && !t->sym_split && count >= 4) {
        uint16_t half = count > SYM_WINDOW_MAX ? SYM_WINDOW_MAX : count;
        uint16_t h_even = (uint16_t)(half & ~1u);
        uint16_t shifted = udp_cross_shifted_base(t, pass, h_even ? h_even : half, now);
        uint16_t ports[SYM_WINDOW_MAX * 2u];
        int reverse = t->udp_punch_role != UDP_PUNCH_LEGACY
                          ? (t->udp_punch_role == UDP_PUNCH_RECEIVE)
                          : !t->initiator;
        unsigned n = udp_cross_sym_ports(shifted ? shifted : t->sym_base, t->sym_up, reverse, half,
                                         ports, (unsigned)(sizeof(ports) / sizeof(ports[0])));
        for (unsigned i = 0; i < n; ++i) {
            op_addr_set_port(&peer, ports[i]);
            udp_packet(fd, &peer, 4, 0, message);
        }
        return;
    }
    uint16_t start = sym_window_base(t->sym_base, t->sym_up, count);
    uint16_t span = sym_window_span(t->sym_base, t->sym_up, count);
    for (uint16_t i = 0; i < span; ++i) {
        op_addr_set_port(&peer, (uint16_t)(t->sym_up ? start + i : start - i));
        udp_packet(fd, &peer, 4, 0, message);
    }
}
static inline void send_udp_punch_window(const tunnel *t, op_socket fd, op_addr peer,
                                         json_object *message, uint16_t count) {
    send_udp_punch_window_pass(t, fd, peer, message, count, 0, mono());
}

static uint16_t udp_birthday_sym_shifted_base(const tunnel *t, uint64_t now) {
    if (!t || !t->sym_base)
        return 0;
    if (!t->peer_udp_rate || !t->peer_udp_learned_at || now <= t->peer_udp_learned_at)
        return t->sym_base;
    double elapsed_s = (double)(now - t->peer_udp_learned_at) / (double)NS;
    if (elapsed_s > 10.0)
        elapsed_s = 10.0;
    int32_t drift = (int32_t)((double)t->peer_udp_rate * elapsed_s + 0.5);
    int dir = t->sym_up ? 1 : -1;
    return udp_port_half_wrap_add(t->sym_base, dir * drift);
}

static unsigned send_udp_punch_window_slice(const tunnel *t, op_socket fd, op_addr peer,
                                            json_object *message, uint16_t total_span,
                                            uint16_t offset, uint16_t count) {
    if (t->sym_split || !total_span || !count)
        return 0;
    uint16_t eff_base = udp_birthday_sym_shifted_base(t, mono());
    if (t->peer_udp_rate && t->peer_udp_learned_at) {
        int dir = t->sym_up ? 1 : -1;
        unsigned sent = 0;
        for (uint16_t i = offset; i < total_span && (unsigned)(i - offset) < count; ++i) {
            op_addr_set_port(&peer, udp_port_half_wrap_add(eff_base, dir * (int32_t)(1u + i)));
            if (!udp_packet(fd, &peer, 4, 0, message))
                ++sent;
        }
        return sent;
    }
    uint16_t start = sym_window_base(eff_base, t->sym_up, total_span);
    uint16_t span = sym_window_span(eff_base, t->sym_up, total_span);
    unsigned sent = 0;
    for (uint16_t i = offset; i < span && (unsigned)(i - offset) < count; ++i) {
        op_addr_set_port(&peer, (uint16_t)(t->sym_up ? start + i : start - i));
        if (!udp_packet(fd, &peer, 4, 0, message))
            ++sent;
    }
    return sent;
}

static uint16_t udp_birthday_sym_span(uint16_t sym_count) {
    if (!sym_count)
        return 0;
    return sym_count > UDP_BIRTHDAY_SYM_SPAN ? sym_count : (uint16_t)UDP_BIRTHDAY_SYM_SPAN;
}
static unsigned udp_birthday_pass_slots(int own_kind, unsigned pass) {
    if (own_kind == 1 && pass < UDP_BIRTHDAY_SYM_PACED_PASSES)
        return UDP_BIRTHDAY_SYM_PACED_SLOTS;
    return UDP_BIRTHDAY_SLOTS_PER_PASS;
}
static unsigned udp_birthday_pass_base(int own_kind, unsigned pass) {
    if (own_kind != 1)
        return pass * UDP_BIRTHDAY_SLOTS_PER_PASS;
    if (pass < UDP_BIRTHDAY_SYM_PACED_PASSES)
        return pass * UDP_BIRTHDAY_SYM_PACED_SLOTS;
    return UDP_BIRTHDAY_SYM_PACED_PASSES * UDP_BIRTHDAY_SYM_PACED_SLOTS +
           (pass - UDP_BIRTHDAY_SYM_PACED_PASSES) * UDP_BIRTHDAY_SLOTS_PER_PASS;
}
static unsigned udp_birthday_sym_bands(uint16_t sym_count) {
    uint16_t target = udp_birthday_sym_span(sym_count);
    if (!target)
        return 0;
    unsigned bands = ((unsigned)target + UDP_BIRTHDAY_SYM_BAND - 1u) / UDP_BIRTHDAY_SYM_BAND;
    return bands > UDP_BIRTHDAY_SYM_MAX_BANDS ? UDP_BIRTHDAY_SYM_MAX_BANDS : bands;
}

/* Local sockets the receiver sprays from. Each one is a separate (socket, destination)
 * pair for the NAT, so it carries its own external mapping: sixteen of them give the
 * peer sixteen ports to hit instead of one. */
static unsigned udp_array_width(void) {
    static unsigned width;
    if (width)
        return width;
    width = UDP_PUNCH_ARRAY;
    const char *text = getenv("FASTP2P_UDP_ARRAY");
    if (text && *text) {
        unsigned long value = strtoul(text, NULL, 10);
        if (value >= 2 && value <= UDP_PUNCH_ARRAY_LIMIT)
            width = (unsigned)value;
    }
    return width;
}
static void open_udp_candidates_capped(fastp2p_client *c, tunnel *t, unsigned width,
                                       unsigned client_cap) {
    if (width > UDP_PUNCH_ARRAY_LIMIT)
        width = UDP_PUNCH_ARRAY_LIMIT;
    unsigned in_use = 0;
    for (int i = 0; i < NT; ++i)
        in_use += c->tunnels[i].udp_candidate_count;
    while (t->udp_candidate_count < width && t->udp_candidate_count < UDP_PUNCH_ARRAY_LIMIT &&
           in_use < client_cap) {
        op_socket fd = socket_bound(1, source_text(c, OP_FAM_V4), 0, 0);
        if (fd < 0)
            break;
        t->udp_candidates[t->udp_candidate_count++] = fd;
        ++in_use;
    }
}
static uint16_t udp_birthday_sym_cand_port(const tunnel *t, uint16_t target_span,
                                           uint16_t offset, uint16_t band_cap,
                                           unsigned sock_idx) {
    if (!t || !target_span || !band_cap)
        return 0;
    if (t->sym_dual_seq && t->peer_udp_seq_q_count >= 2u) {
        if (offset >= target_span)
            return 0;
        unsigned qn = t->peer_udp_seq_q_count;
        unsigned qi = sock_idx % qn;
        unsigned q_slot = sock_idx / qn;
        unsigned band_len = (unsigned)(target_span - offset);
        if (band_len > band_cap)
            band_len = band_cap;
        uint16_t idx = (uint16_t)(offset + (q_slot % band_len));
        double elapsed_s = (t->peer_udp_learned_at && mono() > t->peer_udp_learned_at)
                               ? (double)(mono() - t->peer_udp_learned_at) / (double)NS
                               : 0.0;
        if (elapsed_s > 6.0)
            elapsed_s = 6.0;
        int32_t rshift = (int32_t)((double)t->peer_udp_rate * elapsed_s + 0.5);
        int dir = t->sym_up ? 1 : -1;
        int has_lo = 0, has_hi = 0;
        for (unsigned i = 0; i < qn; ++i) {
            if (t->peer_udp_seq_q[i] < 32768u)
                has_lo = 1;
            else
                has_hi = 1;
        }
        int half_wrap = has_hi ? ((has_lo && qn >= 3u) ? 2 : 0) : 1;
        return tcp_dq_project_port(t->peer_udp_seq_q[qi], dir * (rshift + 1 + (int32_t)idx), half_wrap);
    }
    if (t->peer_udp_rate && t->peer_udp_learned_at) {
        if (offset >= target_span)
            return 0;
        unsigned band_len = (unsigned)(target_span - offset);
        if (band_len > band_cap)
            band_len = band_cap;
        uint16_t idx = (uint16_t)(offset + (sock_idx % band_len));
        uint16_t eff_base = udp_birthday_sym_shifted_base(t, mono());
        int dir = t->sym_up ? 1 : -1;
        return udp_port_half_wrap_add(eff_base, dir * (int32_t)(1u + idx));
    }
    uint16_t start = sym_window_base(t->sym_base, t->sym_up, target_span);
    uint16_t span = sym_window_span(t->sym_base, t->sym_up, target_span);
    if (offset >= span)
        return 0;
    unsigned band_len = (unsigned)(span - offset);
    if (band_len > band_cap)
        band_len = band_cap;
    uint16_t idx = (uint16_t)(offset + (sock_idx % band_len));
    return (uint16_t)(t->sym_up ? start + idx : start - idx);
}

static int udp_both_pba_birthday(const tunnel *t) {
    if (!t || t->lan || t->relay_wait || t->family != OP_FAM_V4)
        return 0;
    if (t->udp_pool_blade_count > 0 || t->peer_udp_blade_count > 0)
        return 0;
    if (t->udp_own_addr_only || t->peer_udp_addr_only)
        return 0;
    if (t->udp_punch_kind != 2 || t->udp_peer_kind != 2 || !t->sym_split)
        return 0;
    unsigned own_b = t->udp_own_pba_hi > t->udp_own_pba_lo
                         ? (unsigned)(t->udp_own_pba_hi - t->udp_own_pba_lo + 1u)
                         : 0u;
    unsigned peer_b = t->peer_udp_pba_hi > t->peer_udp_pba_lo
                          ? (unsigned)(t->peer_udp_pba_hi - t->peer_udp_pba_lo + 1u)
                          : 0u;
    return own_b >= 64u && own_b <= NAT_PBA_MAX_SPAN &&
           peer_b >= 64u && peer_b <= NAT_PBA_MAX_SPAN;
}

static void udp_pba_grid_plan(unsigned max_span, unsigned *socks_out,
                              unsigned *ports_out, unsigned *rounds_out) {
    if (max_span <= 256u) {
        *socks_out = 32u;
        *ports_out = 18u;
        *rounds_out = 1u;
    } else if (max_span <= 512u) {
        *socks_out = 64u;
        *ports_out = 24u;
        *rounds_out = 1u;
    } else if (max_span <= 1024u) {
        *socks_out = 64u;
        *ports_out = 18u;
        *rounds_out = 2u;
    } else {
        *socks_out = 96u;
        *ports_out = 16u;
        *rounds_out = 3u;
    }
}

static uint32_t udp_pba_permute(uint32_t r, uint32_t span, uint32_t seed,
                                uint32_t step, int initiator) {
    if (span <= 1u)
        return 0;
    uint32_t pow2 = 1u;
    unsigned bits = 0;
    while (pow2 < span) {
        pow2 <<= 1;
        ++bits;
    }
    uint32_t mask = pow2 - 1u;
    uint32_t odd1 = (step * 2u + 1u) & mask;
    if (!(odd1 & 1u))
        odd1 |= 1u;
    uint32_t odd2 = ((initiator ? 0x9e37u : 0x85ebu) | 1u) & mask;
    uint32_t c1 = (seed ^ (initiator ? 0x1357u : 0x6429u)) & mask;
    uint32_t c2 = ((seed >> 5) ^ (initiator ? 0x2468u : 0x7531u)) & mask;
    unsigned half_shift = bits >= 2u ? (bits / 2u) : 1u;
    uint32_t x = r;
    do {
        x = (x * odd1 + c1) & mask;
        x ^= x >> half_shift;
        x = (x * odd2 + c2) & mask;
        x ^= x >> 1;
    } while (x >= span);
    return x;
}

static uint16_t udp_pba_grid_port(tunnel *t, unsigned sock_idx, unsigned pass,
                                  unsigned slot_idx, unsigned total_socks,
                                  unsigned total_rounds, unsigned ports_per_sock) {
    if (!t || t->peer_udp_pba_hi <= t->peer_udp_pba_lo)
        return 0;
    unsigned span = (unsigned)(t->peer_udp_pba_hi - t->peer_udp_pba_lo + 1u);
    static const uint16_t steps[] = {251, 389, 509, 641, 769, 997, 1223, 1511};
    if (!t->udp_birthday_step) {
        uint32_t seed_src = t->punch_seed ? t->punch_seed : (uint32_t)random_id();
        uint32_t salt = t->initiator ? 0x1357u : 0x6429u;
        t->udp_birthday_seed = (uint16_t)((seed_src ^ salt) % span);
        t->udp_birthday_step = steps[((seed_src >> 16) + (t->initiator ? 0u : 3u)) %
                                     (sizeof(steps) / sizeof(steps[0]))];
    }
    (void)total_rounds;
    unsigned socks = total_socks ? total_socks : 1u;
    unsigned idx = pass * (socks * ports_per_sock) + sock_idx * ports_per_sock + slot_idx;
    unsigned q = idx / span;
    unsigned r = idx % span;
    uint32_t perm = udp_pba_permute(r, span,
                                    (uint32_t)t->udp_birthday_seed + (uint32_t)t->punch_round * 53u,
                                    t->udp_birthday_step, t->initiator);
    uint32_t offset = (perm + q * 17u) % span;
    return (uint16_t)(t->peer_udp_pba_lo + offset);
}
static uint16_t udp_blade_sym_rx_port(const tunnel *t, unsigned pass, double elapsed_s,
                                      unsigned slot_idx, unsigned span) {
    if (!t || !t->sym_base || !span || slot_idx >= span)
        return 0;
    unsigned rate = t->peer_udp_rate ? t->peer_udp_rate : 250u;
    if (elapsed_s < 0.0)
        elapsed_s = 0.0;
    else if (elapsed_s > 15.0)
        elapsed_s = 15.0;
    unsigned blades = t->udp_pool_blade_count ? t->udp_pool_blade_count : 1u;
    unsigned peer_pass_pkts = blades * UDP_BLADE_SYM_SLOTS_PER_BLADE;
    int32_t drift = (int32_t)((double)rate * elapsed_s + 0.5) +
                    (int32_t)(pass * peer_pass_pkts);
    int dir = t->sym_up ? 1 : -1;
    uint16_t base = t->sym_base;
    unsigned pos = slot_idx;
    unsigned eff_span = span;
    if (t->sym_split && t->sym_alt_base) {
        if ((slot_idx & 1u) != 0u)
            base = t->sym_alt_base;
        pos = slot_idx / 2u;
        eff_span = (span + 1u) / 2u;
    }
    int32_t back = (int32_t)(eff_span / 4u);
    int32_t delta = dir * (drift - back + (int32_t)pos);
    int32_t raw = (int32_t)base + delta;
    if (base >= 1024u && base < 32768u && (raw >= 32768 || raw < 1024) && (pos & 1u) != 0u)
        return udp_port_half_wrap_add(base, delta);
    return tcp_port_wrap_add(base, delta);
}
static void open_udp_candidates(fastp2p_client *c, tunnel *t) {
    open_udp_candidates_capped(c, t, udp_array_width(), UDP_PUNCH_CLIENT_ARRAY);
}
static void open_udp_blade_candidates(fastp2p_client *c, tunnel *t) {
    open_udp_candidates_capped(c, t, UDP_BLADE_ARRAY, UDP_BLADE_CLIENT_ARRAY);
}
static void open_udp_birthday_candidates(fastp2p_client *c, tunnel *t) {
    open_udp_candidates_capped(c, t, UDP_BIRTHDAY_ARRAY, UDP_BIRTHDAY_CLIENT_ARRAY);
}
static uint16_t udp_birthday_port(tunnel *t, unsigned idx) {
    /* Steps are all prime > 7 so gcd(step, 64512) == 1, guaranteeing 64,512
     * strictly distinct pseudo-random ports over [1024..65535]. */
    static const uint16_t steps[] = {251, 389, 509, 641, 769, 997, 1223, 1511};
    if (!t->udp_birthday_step) {
        if (t->punch_seed) {
            uint32_t salt = t->initiator ? 0u : 32256u;
            t->udp_birthday_seed = (uint16_t)((t->punch_seed + salt) % 64512u);
            t->udp_birthday_step = steps[(t->punch_seed >> 16) % (sizeof(steps) / sizeof(steps[0]))];
        } else {
            uint64_t r = random_id();
            t->udp_birthday_seed = (uint16_t)(r % 64512u);
            t->udp_birthday_step = steps[(r >> 16) % (sizeof(steps) / sizeof(steps[0]))];
        }
    }
    if (t->peer_udp_pba_hi > t->peer_udp_pba_lo) {
        unsigned span = (unsigned)(t->peer_udp_pba_hi - t->peer_udp_pba_lo + 1u);
        unsigned focus_cap = span <= 1024u ? span : 1024u;
        if (idx < focus_cap) {
            unsigned step = udp_coprime_step(t->udp_birthday_step, span);
            uint32_t offset = ((uint32_t)t->udp_birthday_seed +
                               (uint32_t)t->punch_round * 37u + idx * step) % span;
            return (uint16_t)(t->peer_udp_pba_lo + offset);
        }
        idx -= focus_cap;
    } else if (t->punch_round < 2u && fastp2p_env_enabled("FASTP2P_HYBRID_PBA_PASS", 1)) {
        if (t->peer_udp_multi_pba_count >= 2u && t->peer_udp_multi_pba_count <= 4u) {
            unsigned total_span = 0u;
            for (unsigned b = 0; b < t->peer_udp_multi_pba_count; ++b)
                total_span += (unsigned)(t->peer_udp_multi_pba_hi[b] - t->peer_udp_multi_pba_lo[b] + 1u);
            unsigned focus_slots = total_span <= 512u ? total_span : 512u;
            if (focus_slots > 0u) {
                if (idx < focus_slots) {
                    unsigned step = udp_coprime_step(t->udp_birthday_step, total_span);
                    uint32_t off = ((uint32_t)t->udp_birthday_seed +
                                    (uint32_t)t->punch_round * 41u + idx * step) %
                                   total_span;
                    for (unsigned b = 0; b < t->peer_udp_multi_pba_count; ++b) {
                        unsigned bspan = (unsigned)(t->peer_udp_multi_pba_hi[b] - t->peer_udp_multi_pba_lo[b] + 1u);
                        if (off < bspan)
                            return (uint16_t)(t->peer_udp_multi_pba_lo[b] + off);
                        off -= bspan;
                    }
                }
                idx -= focus_slots;
            }
        } else if (t->peer_udp_mod_step >= 2u && t->peer_udp_mod_step <= 64u) {
            if (idx < 512u) {
                unsigned m = t->peer_udp_mod_step;
                uint32_t first_p = 1024u;
                uint32_t rem0 = first_p % m;
                if (rem0 != t->peer_udp_mod_rem)
                    first_p += (t->peer_udp_mod_rem + m - rem0) % m;
                if (first_p <= 65535u) {
                    unsigned count = (unsigned)((65535u - first_p) / m) + 1u;
                    unsigned step = udp_coprime_step(t->udp_birthday_step, count);
                    uint32_t k = ((uint32_t)t->udp_birthday_seed +
                                  (uint32_t)t->punch_round * 43u + idx * step) %
                                 count;
                    return (uint16_t)(first_p + k * m);
                }
            }
            idx -= 512u;
        }
    }
    uint32_t seq = t->punch_seed ? (t->punch_round * 2048u + idx) : idx;
    return (uint16_t)(1024u + (((uint32_t)t->udp_birthday_seed + seq * (uint32_t)t->udp_birthday_step) % 64512u));
}
static uint16_t udp_dyadic_comb_port(tunnel *t, unsigned idx) {
    if (t->peer_udp_pba_hi > t->peer_udp_pba_lo)
        return udp_birthday_port(t, idx);
    uint32_t seed_raw = t->punch_seed;
    if (!seed_raw) {
        if (!t->udp_birthday_step) {
            uint64_t r = random_id();
            t->udp_birthday_seed = (uint16_t)(r % 64512u);
            t->udp_birthday_step = 251u;
        }
        seed_raw = ((uint32_t)t->udp_birthday_seed << 5) ^ 0x9e3779b9u;
    }
    int hybrid_ok = t->punch_round < 3u && fastp2p_env_enabled("FASTP2P_HYBRID_PBA_PASS", 1);
    if (hybrid_ok && t->peer_udp_multi_pba_count >= 2u && t->peer_udp_multi_pba_count <= 4u) {
        unsigned total_span = 0u;
        for (unsigned b = 0; b < t->peer_udp_multi_pba_count; ++b)
            total_span += (unsigned)(t->peer_udp_multi_pba_hi[b] - t->peer_udp_multi_pba_lo[b] + 1u);
        unsigned focus_slots = total_span <= 512u ? total_span : 512u;
        if (focus_slots > 0u) {
            if (idx < focus_slots) {
                unsigned step = udp_coprime_step(t->udp_birthday_step ? t->udp_birthday_step : 251u, total_span);
                uint32_t off = ((seed_raw % total_span) + (uint32_t)t->punch_round * 41u + idx * step) %
                               total_span;
                for (unsigned b = 0; b < t->peer_udp_multi_pba_count; ++b) {
                    unsigned bspan = (unsigned)(t->peer_udp_multi_pba_hi[b] - t->peer_udp_multi_pba_lo[b] + 1u);
                    if (off < bspan)
                        return (uint16_t)(t->peer_udp_multi_pba_lo[b] + off);
                    off -= bspan;
                }
            }
            idx -= focus_slots;
        }
    }
    unsigned base_r0 = seed_raw & 15u;
    unsigned base_r = base_r0 + ((t->punch_round & 1u) ? 16u : 0u);
    if (hybrid_ok && t->peer_udp_mod_step >= 2u && t->peer_udp_mod_step <= 64u) {
        unsigned m = t->peer_udp_mod_step;
        if ((m & (m - 1u)) != 0u) {
            if (idx < 504u) {
                uint32_t first_p = 1024u;
                uint32_t rem0 = first_p % m;
                if (rem0 != t->peer_udp_mod_rem)
                    first_p += (t->peer_udp_mod_rem + m - rem0) % m;
                if (first_p <= 65535u) {
                    unsigned count = (unsigned)((65535u - first_p) / m) + 1u;
                    unsigned step = udp_coprime_step(t->udp_birthday_step ? t->udp_birthday_step : 251u, count);
                    uint32_t k = ((seed_raw % count) + (uint32_t)t->punch_round * 43u + idx * step) % count;
                    return (uint16_t)(first_p + k * m);
                }
            }
            idx -= 504u;
        }
        unsigned m2 = m & (~m + 1u);
        if (m2 >= 32u) {
            base_r = (unsigned)t->peer_udp_mod_rem & 31u;
        } else if (m2 == 16u) {
            base_r0 = (unsigned)t->peer_udp_mod_rem & 15u;
            base_r = base_r0 + ((t->punch_round & 1u) ? 16u : 0u);
        } else if (m2 == 8u) {
            unsigned c0 = (seed_raw >> 3) & 1u;
            unsigned rem8 = (unsigned)t->peer_udp_mod_rem & 7u;
            if (t->punch_round == 0u)
                base_r = (c0 << 3) | rem8;
            else if (t->punch_round == 1u)
                base_r = (((c0 ^ 1u) << 3) | rem8) + 16u;
            else
                base_r = ((c0 << 3) | rem8) + 16u;
        } else if (m2 == 4u) {
            unsigned coset32 = ((seed_raw >> 2) + t->punch_round * 3u) & 7u;
            base_r = (coset32 << 2) | ((unsigned)t->peer_udp_mod_rem & 3u);
        } else if (m2 == 2u) {
            unsigned coset32 = ((seed_raw >> 1) + t->punch_round * 5u) & 15u;
            base_r = (coset32 << 1) | ((unsigned)t->peer_udp_mod_rem & 1u);
        }
    } else if (t->punch_round >= 2u) {
        /* Rounds 0-1 stay bit-identical; Round 2 flips parity (mod 2) and Round 3 tests a 3rd
         * mod-4/8/16 coset so unannounced parity/NPU-sharded NATs never fail all 4 rounds. */
        unsigned r_xor = (t->punch_round & 1u) ? 3u : 1u;
        base_r0 = (seed_raw & 15u) ^ r_xor;
        base_r = base_r0 + ((t->punch_round & 1u) ? 16u : 0u);
    }
    unsigned seed_b = ((seed_raw >> 4) + t->punch_round * 73u) % 504u;
    /* 64,512 == 504 * 128 == 1,008 * 64 == 2,016 * 32 == 4,032 * 16, and gcd(197, 504) == 1.
     * Sub-stages 0..7 refine [1024..65535] at strides 128 -> 64 -> 32 -> 16 with zero duplicates. */
    unsigned sub = (idx / 504u) & 7u;
    unsigned b_idx = idx % 504u;
    static const unsigned sub_off[8] = {0u, 64u, 32u, 96u, 16u, 80u, 48u, 112u};
    unsigned bucket = (seed_b + b_idx * 197u) % 504u;
    unsigned within = (base_r + sub_off[sub]) & 127u;
    return (uint16_t)(1024u + bucket * 128u + within);
}
static int udp_blade_sample_start(fastp2p_client *c, tunnel *t, uint64_t now) {
    const fp_tcp_family *cat = &c->tcp_nat.family[OP_FAM_V4];
    int have_tcp = cat->collected && cat->samples >= 2;
    int have_udp = c->udp_pool_witness_count >= 2;
    if (!have_tcp && !have_udp)
        return 0;
    op_addr blades[TCP_POOL_ADDR_MAX];
    unsigned blade_count = 0;
    if (have_tcp) {
        for (unsigned i = 0; i < cat->samples && i < FP_TCP_PROBE_MAX && blade_count < TCP_POOL_ADDR_MAX; ++i) {
            if (!cat->mapped[i].len || !op_addr_port(&cat->mapped[i]))
                continue;
            unsigned k;
            for (k = 0; k < blade_count; ++k)
                if (same_host(&blades[k], &cat->mapped[i]))
                    break;
            if (k == blade_count) {
                blades[blade_count] = cat->mapped[i];
                op_addr_set_port(&blades[blade_count], 0);
                ++blade_count;
            }
        }
    }
    if (have_udp) {
        for (unsigned i = 0; i < c->udp_pool_witness_count && i < FP_TCP_PROBE_MAX &&
                             blade_count < TCP_POOL_ADDR_MAX; ++i) {
            if (!c->udp_pool_witness_mapped[i].len || !op_addr_port(&c->udp_pool_witness_mapped[i]))
                continue;
            unsigned k;
            for (k = 0; k < blade_count; ++k)
                if (same_host(&blades[k], &c->udp_pool_witness_mapped[i]))
                    break;
            if (k == blade_count) {
                blades[blade_count] = c->udp_pool_witness_mapped[i];
                op_addr_set_port(&blades[blade_count], 0);
                ++blade_count;
            }
        }
    }
    if (blade_count < 2) {
        if (c->udp_split_eim && !t->udp_peer_cone && t->probes[OP_FAM_V4].fd >= 0) {
            t->own_udp_split_eim_count = 0;
            udp_split_eim_append_port(t->own_udp_split_eim_ports, &t->own_udp_split_eim_count, t->mapped_port);
            for (int i = 0; i < UDP_MAPPING_SAMPLES; ++i)
                udp_split_eim_append_port(t->own_udp_split_eim_ports, &t->own_udp_split_eim_count,
                                          t->probes[OP_FAM_V4].udp_ports[i]);
            unsigned want_pools = c->udp_split_eim_pools >= 2u
                                      ? (c->udp_split_eim_pools <= 4u ? c->udp_split_eim_pools : 4u)
                                      : 2u;
            if (t->own_udp_split_eim_count >= want_pools || c->udp_pool_witness_count < 2u)
                return 0;
            uint16_t cl_p[4] = {0};
            unsigned cl_n = 0;
            memset(&t->udp_sample, 0, sizeof(t->udp_sample));
            t->udp_sample.fd = t->probes[OP_FAM_V4].fd;
            t->udp_sample.borrowed_probe_fd = 1;
            t->udp_sample.subpool_mode = 4;
            for (unsigned i = 0; i < c->udp_pool_witness_count && i < FP_TCP_PROBE_MAX &&
                                 t->udp_sample.probe_count < 6u; ++i) {
                uint16_t wp = op_addr_port(&c->udp_pool_witness_mapped[i]);
                uint16_t dport = op_addr_port(&c->udp_pool_witnesses[i]);
                if (wp < 1024u || !dport || dport == 27180u || dport == 27181u)
                    continue;
                int fcl = -1;
                for (unsigned q = 0; q < cl_n; ++q) {
                    if (abs((int)wp - (int)cl_p[q]) <= 16) {
                        fcl = (int)q;
                        break;
                    }
                }
                if (fcl < 0) {
                    if (cl_n >= 4u)
                        continue;
                    fcl = (int)cl_n;
                    cl_p[cl_n++] = wp;
                }
                unsigned b_slot = (unsigned)fcl;
                unsigned ex = 0;
                for (unsigned p = 0; p < t->udp_sample.probe_count; ++p)
                    if (t->udp_sample.blade_idx[p] == b_slot)
                        ++ex;
                if (ex >= 2u)
                    continue;
                unsigned pi = t->udp_sample.probe_count;
                for (int k = 0; k < FP_STUN_NONCE; ++k)
                    t->udp_sample.tid[pi][k] = (uint8_t)random_id();
                uint8_t req[64];
                size_t rlen = fp_stun_request(req, sizeof(req), t->udp_sample.tid[pi], 0, 0);
                op_addr dst = c->udp_pool_witnesses[i];
                if (rlen && op_sendto(t->udp_sample.fd, req, rlen, MSG_DONTWAIT, &dst.u.sa, dst.len) >= 0) {
                    t->udp_sample.target[pi] = dst;
                    t->udp_sample.blade_idx[pi] = b_slot;
                    ++t->udp_sample.probe_count;
                }
            }
            if (!t->udp_sample.probe_count || !cl_n) {
                t->udp_sample.fd = -1;
                t->udp_sample.borrowed_probe_fd = 0;
                t->udp_sample.subpool_mode = 0;
                return 0;
            }
            t->udp_sample.blade_count = cl_n;
            t->state = T_UDP_SAMPLE;
            t->deadline = now + 200 * MS;
            return 1;
        }
        int want_multiseq = c->udp_multi_pool_seq && !c->udp_dest_hashed;
        int want_hashed_pba = c->udp_dest_hashed && !t->udp_peer_cone;
        uint16_t pba_lo = 0, pba_hi = 0;
        int want_compact_pba = !want_multiseq && !want_hashed_pba && !t->udp_peer_cone &&
                               c->udp_pool_witness_count >= 6u &&
                               detect_udp_pba_block(c, t, &pba_lo, &pba_hi) &&
                               (unsigned)(pba_hi - pba_lo + 1u) >= 64u &&
                               (unsigned)(pba_hi - pba_lo + 1u) <= 512u;
        if (want_compact_pba) {
            uint16_t mid = (uint16_t)((uint32_t)pba_lo + ((uint32_t)pba_hi - (uint32_t)pba_lo + 1u) / 2u);
            int have_lo = t->mapped_port >= pba_lo && t->mapped_port < mid;
            int have_hi = t->mapped_port >= mid && t->mapped_port <= pba_hi;
            for (int i = 0; i < UDP_MAPPING_SAMPLES; ++i) {
                uint16_t up = t->probes[OP_FAM_V4].udp_ports[i];
                if (up >= pba_lo && up < mid) have_lo = 1;
                if (up >= mid && up <= pba_hi) have_hi = 1;
            }
            for (int k = 0; k < UDP_AUX_PROBES; ++k) {
                uint16_t ap = t->probes[OP_FAM_V4].udp_aux_ports[k];
                if (ap >= pba_lo && ap < mid) have_lo = 1;
                if (ap >= mid && ap <= pba_hi) have_hi = 1;
            }
            if (have_lo && have_hi)
                return 0;
            op_socket sfd = socket_bound(1, source_text(c, OP_FAM_V4), 0, 0);
            if (sfd < 0)
                return 0;
            memset(&t->udp_sample, 0, sizeof(t->udp_sample));
            t->udp_sample.fd = sfd;
            t->udp_sample.subpool_mode = 3;
            int sent_lo = have_lo, sent_hi = have_hi;
            for (unsigned i = 0; i < c->udp_pool_witness_count && i < FP_TCP_PROBE_MAX &&
                                 t->udp_sample.probe_count < 2u; ++i) {
                uint16_t wp = op_addr_port(&c->udp_pool_witness_mapped[i]);
                uint16_t dport = op_addr_port(&c->udp_pool_witnesses[i]);
                if (wp < pba_lo || wp > pba_hi || !dport || dport == 27180u || dport == 27181u)
                    continue;
                unsigned slot_b = wp >= mid ? 1u : 0u;
                if ((slot_b == 0u && sent_lo) || (slot_b == 1u && sent_hi))
                    continue;
                unsigned pi = t->udp_sample.probe_count;
                for (int k = 0; k < FP_STUN_NONCE; ++k)
                    t->udp_sample.tid[pi][k] = (uint8_t)random_id();
                uint8_t req[64];
                size_t rlen = fp_stun_request(req, sizeof(req), t->udp_sample.tid[pi], 0, 0);
                op_addr dst = c->udp_pool_witnesses[i];
                if (rlen && op_sendto(sfd, req, rlen, MSG_DONTWAIT, &dst.u.sa, dst.len) >= 0) {
                    t->udp_sample.target[pi] = dst;
                    t->udp_sample.blade_idx[pi] = pi;
                    ++t->udp_sample.probe_count;
                    if (slot_b == 0u) sent_lo = 1;
                    else sent_hi = 1;
                }
            }
            if (!t->udp_sample.probe_count) {
                op_close(sfd);
                t->udp_sample.fd = -1;
                t->udp_sample.subpool_mode = 0;
                return 0;
            }
            t->udp_sample.blade_count = t->udp_sample.probe_count;
            t->state = T_UDP_SAMPLE;
            t->deadline = now + 220 * MS;
            return 1;
        }
        if ((!want_multiseq && !want_hashed_pba) || c->udp_pool_witness_count < 3u)
            return 0;
        uint16_t cl_ports[DQ_QUEUE_MAX] = {0};
        unsigned cl_cnt = 0;
        op_socket sfd = socket_bound(1, source_text(c, OP_FAM_V4), 0, 0);
        if (sfd < 0)
            return 0;
        op_socket sfd_alt = -1;
        if (want_hashed_pba) {
            unsigned want_par = (socket_port(sfd) & 1u) ^ 1u;
            op_socket spares[4] = {-1, -1, -1, -1};
            for (int a = 0; a < 4; ++a) {
                op_socket cand = socket_bound(1, source_text(c, OP_FAM_V4), 0, 0);
                if (cand < 0)
                    break;
                if ((socket_port(cand) & 1u) == want_par) {
                    sfd_alt = cand;
                    break;
                }
                spares[a] = cand;
            }
            for (int a = 0; a < 4; ++a)
                if (spares[a] >= 0)
                    op_close(spares[a]);
        }
        t->own_udp_hashed_pool_count = 0;
        memset(&t->udp_sample, 0, sizeof(t->udp_sample));
        t->udp_sample.fd = sfd;
        if (sfd_alt >= 0) {
            t->udp_sample.fd_alt = sfd_alt;
            t->udp_sample.has_fd_alt = 1;
        }
        t->udp_sample.subpool_mode = want_hashed_pba ? 2 : 1;
        for (unsigned i = 0; i < c->udp_pool_witness_count && i < FP_TCP_PROBE_MAX &&
                             t->udp_sample.probe_count < UDP_BLADE_PROBES_MAX;
             ++i) {
            uint16_t wp = op_addr_port(&c->udp_pool_witness_mapped[i]);
            uint16_t dport = op_addr_port(&c->udp_pool_witnesses[i]);
            if (wp < 1024u || !dport || dport == 27180u || dport == 27181u)
                continue;
            int found_cl = -1;
            for (unsigned q = 0; q < cl_cnt; ++q) {
                if (abs((int)wp - (int)cl_ports[q]) <= 512) {
                    found_cl = (int)q;
                    break;
                }
            }
            if (found_cl < 0) {
                if (cl_cnt >= DQ_QUEUE_MAX)
                    continue;
                found_cl = (int)cl_cnt;
                cl_ports[cl_cnt++] = wp;
            }
            unsigned b_slot = (unsigned)found_cl;
            unsigned existing_for_b = 0;
            for (unsigned p = 0; p < t->udp_sample.probe_count; ++p)
                if (t->udp_sample.blade_idx[p] == b_slot)
                    ++existing_for_b;
            unsigned per_slot_cap = want_hashed_pba ? 1u : 2u;
            if (existing_for_b >= per_slot_cap)
                continue;
            op_addr dst = c->udp_pool_witnesses[i];
            {
                unsigned pi = t->udp_sample.probe_count;
                for (int k = 0; k < FP_STUN_NONCE; ++k)
                    t->udp_sample.tid[pi][k] = (uint8_t)random_id();
                uint8_t req[64];
                size_t rlen = fp_stun_request(req, sizeof(req), t->udp_sample.tid[pi], 0, 0);
                if (rlen && op_sendto(sfd, req, rlen, MSG_DONTWAIT, &dst.u.sa, dst.len) >= 0) {
                    t->udp_sample.target[pi] = dst;
                    t->udp_sample.blade_idx[pi] = b_slot;
                    ++t->udp_sample.probe_count;
                }
            }
            if (want_hashed_pba && sfd_alt >= 0 && b_slot + DQ_QUEUE_MAX < TCP_POOL_ADDR_MAX &&
                t->udp_sample.probe_count < UDP_BLADE_PROBES_MAX) {
                unsigned pi2 = t->udp_sample.probe_count;
                for (int k = 0; k < FP_STUN_NONCE; ++k)
                    t->udp_sample.tid[pi2][k] = (uint8_t)random_id();
                uint8_t req2[64];
                size_t rlen2 = fp_stun_request(req2, sizeof(req2), t->udp_sample.tid[pi2], 0, 0);
                if (rlen2 && op_sendto(sfd_alt, req2, rlen2, MSG_DONTWAIT, &dst.u.sa, dst.len) >= 0) {
                    t->udp_sample.target[pi2] = dst;
                    t->udp_sample.blade_idx[pi2] = b_slot + DQ_QUEUE_MAX;
                    ++t->udp_sample.probe_count;
                }
            }
        }
        if (!t->udp_sample.probe_count || !cl_cnt) {
            op_close(sfd);
            if (sfd_alt >= 0)
                op_close(sfd_alt);
            t->udp_sample.fd = -1;
            t->udp_sample.fd_alt = -1;
            t->udp_sample.has_fd_alt = 0;
            t->udp_sample.subpool_mode = 0;
            return 0;
        }
        t->udp_sample.blade_count = (want_hashed_pba && sfd_alt >= 0) ? TCP_POOL_ADDR_MAX : cl_cnt;
        t->state = T_UDP_SAMPLE;
        t->deadline = now + UDP_SUBPOOL_SAMPLE_DEADLINE_MS * MS;
        return 1;
    }
    op_socket fd = socket_bound(1, source_text(c, OP_FAM_V4), 0, 0);
    if (fd < 0)
        return 0;
    memset(&t->udp_sample, 0, sizeof(t->udp_sample));
    t->udp_sample.fd = fd;
    t->udp_sample.blade_count = blade_count;
    op_addr gw_mapped = {0};
    int have_gw = !op_addr_from_text(&gw_mapped, t->mapped_ip, t->mapped_port);
    for (unsigned b = 0; b < blade_count; ++b) {
        if (have_gw && same_host(&gw_mapped, &blades[b])) {
            t->udp_sample.blade_done[b] = 1;
            t->udp_sample.blade_mapped[b] = gw_mapped;
            ++t->udp_sample.answered_blades;
            continue;
        }
        unsigned added = 0;
        for (unsigned i = 0; have_udp && i < c->udp_pool_witness_count && added < 2 &&
                             t->udp_sample.probe_count < UDP_BLADE_PROBES_MAX; ++i) {
            if (!same_host(&c->udp_pool_witness_mapped[i], &blades[b]))
                continue;
            uint16_t dport = op_addr_port(&c->udp_pool_witnesses[i]);
            if (!dport || dport == 27180 || dport == 27181)
                continue;
            int dup = 0;
            for (unsigned p = 0; p < t->udp_sample.probe_count; ++p)
                if (op_addr_equal(&t->udp_sample.target[p], &c->udp_pool_witnesses[i]) &&
                    op_addr_port(&t->udp_sample.target[p]) == dport) {
                    dup = 1;
                    break;
                }
            if (dup)
                continue;
            unsigned pi = t->udp_sample.probe_count;
            for (int k = 0; k < FP_STUN_NONCE; ++k)
                t->udp_sample.tid[pi][k] = (uint8_t)random_id();
            uint8_t req[64];
            size_t rlen = fp_stun_request(req, sizeof(req), t->udp_sample.tid[pi], 0, 0);
            if (!rlen)
                continue;
            op_addr dst = c->udp_pool_witnesses[i];
            if (op_sendto(fd, req, rlen, MSG_DONTWAIT, &dst.u.sa, dst.len) < 0)
                continue;
            t->udp_sample.target[pi] = dst;
            t->udp_sample.blade_idx[pi] = b;
            ++t->udp_sample.probe_count;
            ++added;
        }
        for (int pass = 0; have_tcp && pass < 2 && added < 2; ++pass) {
            for (unsigned i = 0; i < cat->samples && i < FP_TCP_PROBE_MAX && added < 2 &&
                                 t->udp_sample.probe_count < UDP_BLADE_PROBES_MAX; ++i) {
                if (!same_host(&cat->mapped[i], &blades[b]))
                    continue;
                uint16_t dport = op_addr_port(&cat->target_used[i]);
                if (!dport || dport == 27180 || dport == 27181)
                    continue;
                if (pass == 0 && dport != 3478)
                    continue;
                if (pass == 1 && dport == 3478)
                    continue;
                int dup = 0;
                for (unsigned p = 0; p < t->udp_sample.probe_count; ++p)
                    if (op_addr_equal(&t->udp_sample.target[p], &cat->target_used[i]) &&
                        op_addr_port(&t->udp_sample.target[p]) == dport) {
                        dup = 1;
                        break;
                    }
                if (dup)
                    continue;
                unsigned pi = t->udp_sample.probe_count;
                for (int k = 0; k < FP_STUN_NONCE; ++k)
                    t->udp_sample.tid[pi][k] = (uint8_t)random_id();
                uint8_t req[64];
                size_t rlen = fp_stun_request(req, sizeof(req), t->udp_sample.tid[pi], 0, 0);
                if (!rlen)
                    continue;
                op_addr dst = cat->target_used[i];
                op_addr_set_port(&dst, dport);
                if (op_sendto(fd, req, rlen, MSG_DONTWAIT, &dst.u.sa, dst.len) < 0)
                    continue;
                t->udp_sample.target[pi] = dst;
                t->udp_sample.blade_idx[pi] = b;
                ++t->udp_sample.probe_count;
                ++added;
            }
        }
    }
    if (!t->udp_sample.probe_count) {
        op_close(fd);
        t->udp_sample.fd = -1;
        return 0;
    }
    t->state = T_UDP_SAMPLE;
    t->deadline = now + UDP_BLADE_SAMPLE_DEADLINE_MS * MS;
    return 1;
}
static void udp_blade_sample_tick(fastp2p_client *c, int ti, uint64_t now) {
    tunnel *t = &c->tunnels[ti];
    udp_blade_sample *s = &t->udp_sample;
    for (int fdi = 0; fdi < 2; ++fdi) {
        op_socket rfd = fdi == 0 ? s->fd : (s->has_fd_alt ? s->fd_alt : -1);
        if (rfd < 0)
            continue;
        uint8_t buf[1024];
        op_addr from;
        for (int k = 0; k < 32; ++k) {
            memset(&from, 0, sizeof(from));
            from.len = (op_socklen)sizeof(from.u.storage);
            op_ssize n = op_recvfrom(rfd, buf, sizeof(buf), MSG_DONTWAIT, &from.u.sa, &from.len);
            if (n < 0)
                break;
            for (unsigned p = 0; p < s->probe_count; ++p) {
                fp_stun_mapped mapped;
                if (!fp_stun_response(buf, (size_t)n, s->tid[p], &mapped) || !mapped.valid ||
                    !op_addr_port(&mapped.address))
                    continue;
                unsigned b = s->blade_idx[p];
                if (b < s->blade_count && !s->blade_done[b]) {
                    s->blade_done[b] = 1;
                    s->blade_mapped[b] = mapped.address;
                    ++s->answered_blades;
                }
                break;
            }
        }
    }
    if (s->answered_blades < s->blade_count && now < t->deadline)
        return;
    if (s->fd >= 0) {
        if (!s->borrowed_probe_fd)
            op_close(s->fd);
        s->fd = -1;
        s->borrowed_probe_fd = 0;
    }
    if (s->has_fd_alt && s->fd_alt >= 0) {
        op_close(s->fd_alt);
        s->fd_alt = -1;
        s->has_fd_alt = 0;
    }
    if (s->subpool_mode == 4) {
        s->subpool_mode = 0;
        unsigned fresh_se = 0;
        for (unsigned b = 0; b < s->blade_count; ++b) {
            if (s->blade_done[b] && s->blade_mapped[b].len) {
                uint16_t mp = op_addr_port(&s->blade_mapped[b]);
                if (mp >= 1024u) {
                    udp_split_eim_append_port(t->own_udp_split_eim_ports, &t->own_udp_split_eim_count, mp);
                    ++fresh_se;
                }
            }
        }
        if (fresh_se)
            t->udp_sample_at = now;
        probe_complete(c, ti);
        return;
    }
    if (s->subpool_mode == 3) {
        s->subpool_mode = 0;
        uint16_t pba_lo = 0, pba_hi = 0;
        if (detect_udp_pba_block(c, t, &pba_lo, &pba_hi)) {
            uint16_t pts[4];
            size_t pn = 0;
            for (unsigned b = 0; b < s->blade_count; ++b)
                if (s->blade_done[b] && s->blade_mapped[b].len)
                    append_sample_port(pts, &pn, 4, op_addr_port(&s->blade_mapped[b]));
            if (pn) {
                compute_pba_tips(pts, pn, pba_lo, pba_hi, &t->udp_own_pba_tip1, &t->udp_own_pba_tip2);
                t->udp_sample_at = now;
            }
        }
        probe_complete(c, ti);
        return;
    }
    if (s->subpool_mode == 2) {
        s->subpool_mode = 0;
        t->own_udp_hashed_pool_count = 0;
        unsigned fresh_hp = 0;
        for (unsigned b = 0; b < s->blade_count; ++b) {
            if (!s->blade_done[b] || !s->blade_mapped[b].len)
                continue;
            uint16_t mp = op_addr_port(&s->blade_mapped[b]);
            if (mp < 1024u)
                continue;
            ++fresh_hp;
            int hit = -1;
            for (unsigned k = 0; k < t->own_udp_hashed_pool_count; ++k) {
                if (abs((int)mp - (int)t->own_udp_hashed_pools[k]) < 128) {
                    if (mp > t->own_udp_hashed_pools[k])
                        t->own_udp_hashed_pools[k] = mp;
                    hit = (int)k;
                    break;
                }
            }
            if (hit < 0 && t->own_udp_hashed_pool_count < TCP_POOL_ADDR_MAX)
                t->own_udp_hashed_pools[t->own_udp_hashed_pool_count++] = mp;
        }
        if (fresh_hp)
            t->udp_sample_at = now;
        probe_complete(c, ti);
        return;
    }
    if (s->subpool_mode) {
        s->subpool_mode = 0;
        unsigned fresh_q = 0;
        for (unsigned b = 0; b < s->blade_count; ++b) {
            if (!s->blade_done[b] || !s->blade_mapped[b].len)
                continue;
            uint16_t mp = op_addr_port(&s->blade_mapped[b]);
            if (mp < 1024u)
                continue;
            ++fresh_q;
            if (mp >= 33000u && c->udp_dq_half == 1)
                c->udp_dq_half = 2;
            int match = -1;
            unsigned eff_r = c->udp_dq_rate ? c->udp_dq_rate : 16u;
            int dir = c->nat[OP_FAM_V4].type == NAT_EASY_SYM_DEC ? -1 : 1;
            for (unsigned q = 0; q < DQ_QUEUE_MAX; ++q) {
                if (!c->udp_dq_port[q] || !c->udp_dq_at[q] || now < c->udp_dq_at[q] ||
                    now - c->udp_dq_at[q] > 90 * NS)
                    continue;
                double dt_s = (double)(now - c->udp_dq_at[q]) / (double)NS;
                uint16_t proj = tcp_dq_project_port(c->udp_dq_port[q],
                                                    dir * (int32_t)((double)eff_r * dt_s + 0.5),
                                                    c->udp_dq_half);
                if (tcp_dq_min_dist(mp, proj, c->udp_dq_half) <= 3072u) {
                    match = (int)q;
                    if (dt_s >= 1.5) {
                        uint16_t fwd = (c->udp_dq_half && mp < 32768u && c->udp_dq_port[q] < 32768u)
                                           ? (uint16_t)(((uint32_t)mp + 31744u - c->udp_dq_port[q]) % 31744u)
                                       : (c->udp_dq_half == 2 && mp >= 32768u && c->udp_dq_port[q] >= 32768u)
                                           ? (uint16_t)(((uint32_t)mp + 32768u - c->udp_dq_port[q]) % 32768u)
                                           : (dir > 0 ? tcp_port_fwd_diff(mp, c->udp_dq_port[q])
                                                      : tcp_port_fwd_diff(c->udp_dq_port[q], mp));
                        if (fwd > 0u && fwd <= 8192u) {
                            unsigned r = (unsigned)((double)fwd / dt_s + 0.5);
                            if (r <= UDP_SYM_RATE_MAX)
                                c->udp_dq_rate = c->udp_dq_rate ? (c->udp_dq_rate + r) / 2u : r;
                        }
                    }
                    break;
                }
            }
            if (match < 0) {
                unsigned oldest = 0;
                for (unsigned q = 0; q < DQ_QUEUE_MAX; ++q) {
                    if (!c->udp_dq_port[q] || (now > c->udp_dq_at[q] && now - c->udp_dq_at[q] > 90 * NS)) {
                        match = (int)q;
                        break;
                    }
                    if (c->udp_dq_at[q] < c->udp_dq_at[oldest])
                        oldest = q;
                }
                if (match < 0)
                    match = (int)oldest;
            }
            c->udp_dq_port[match] = mp;
            c->udp_dq_at[match] = now;
        }
        if (fresh_q)
            t->udp_sample_at = now;
        probe_complete(c, ti);
        return;
    }
    op_addr answered[TCP_POOL_ADDR_MAX];
    unsigned n_ans = 0;
    for (unsigned b = 0; b < s->blade_count && n_ans < TCP_POOL_ADDR_MAX; ++b)
        if (s->blade_done[b] && s->blade_mapped[b].len && op_addr_port(&s->blade_mapped[b]))
            answered[n_ans++] = s->blade_mapped[b];
    t->udp_pool_degraded = (s->blade_count > 0 && n_ans < s->blade_count) ? 1 : 0;
    if (n_ans) {
        tcp_blades_update_ex(c->udp_blades, &c->udp_blade_count, answered, n_ans, t->local_port, now);
        t->udp_sample_at = now;
    }
    t->udp_pool_blade_count = tcp_blades_export(c->udp_blades, c->udp_blade_count, now,
                                                  t->udp_pool_blades, TCP_POOL_ADDR_MAX);
    if (t->local_port >= 1024u && t->mapped_port == t->local_port) {
        for (unsigned k = 0; k < t->udp_pool_blade_count; ++k) {
            if (t->udp_pool_blades[k].rate == 0 &&
                (!t->udp_pool_blades[k].local_port ||
                 t->udp_pool_blades[k].port == t->udp_pool_blades[k].local_port)) {
                t->udp_pool_blades[k].port = t->mapped_port;
                t->udp_pool_blades[k].local_port = t->local_port;
                op_addr_set_port(&t->udp_pool_blades[k].addr, t->mapped_port);
            }
        }
    }
    const fp_tcp_family *cat = &c->tcp_nat.family[OP_FAM_V4];
    for (unsigned i = 0; i < cat->samples && i < FP_TCP_PROBE_MAX &&
                         t->udp_pool_blade_count < TCP_POOL_ADDR_MAX; ++i) {
        if (!cat->mapped[i].len)
            continue;
        int seen = 0;
        for (unsigned k = 0; k < t->udp_pool_blade_count; ++k)
            if (same_host(&t->udp_pool_blades[k].addr, &cat->mapped[i])) {
                seen = 1;
                break;
            }
        if (!seen && t->mapped_port) {
            tcp_blade *fb = &t->udp_pool_blades[t->udp_pool_blade_count++];
            memset(fb, 0, sizeof(*fb));
            fb->addr = cat->mapped[i];
            op_addr_set_port(&fb->addr, t->mapped_port);
            fb->port = t->mapped_port;
            fb->rate = 0;
            fb->at = now;
        }
    }
    if (t->udp_pool_blade_count) {
        char first[OP_ADDR_TEXT] = "";
        op_addr_text(&t->udp_pool_blades[0].addr, first, sizeof(first));
        char note[224];
        snprintf(note, sizeof(note),
                 "UDP blade pool: %u blades (%u fresh; first %s:%u rate %u/s)",
                 t->udp_pool_blade_count, n_ans, first, (unsigned)t->udp_pool_blades[0].port,
                 (unsigned)t->udp_pool_blades[0].rate);
        emit(c, FASTP2P_EVENT_TUNNEL, t->id, 0, note);
    }
    probe_complete(c, ti);
}
static int udp_peer_addr_matches(const tunnel *t, const op_addr *from, const op_addr *peer) {
    if (t->lan && op_addr_private(from))
        return 1;
    if (peer_host_matches(from, peer))
        return 1;
    for (unsigned i = 0; i < t->peer_udp_blade_count; ++i)
        if (same_host(from, &t->peer_udp_blades[i].addr))
            return 1;
    return 0;
}

/* The punch exchange cares about the host, not the port: a symmetric NAT gives the peer
 * a different port towards us than the one in the offer, and the offer's port was
 * measured towards the gateway. Requiring both meant dropping every packet that actually
 * arrived - the only packets that prove the hole is open. */
static int same_host(const op_addr *a, const op_addr *b) {
    if (op_addr_family(a) != op_addr_family(b))
        return 0;
    op_addr left = *a, right = *b;
    op_addr_set_port(&left, 0);
    op_addr_set_port(&right, 0);
    return op_addr_equal(&left, &right);
}
/* A carrier NAT can hand out a different public address per destination, so the address a
 * peer announced (measured towards the gateway) is not always the one its packets arrive
 * from: 223.104.85.219 and .223 were seen for the same phone. Accepting only an exact host
 * match dropped every packet of exactly the pair that needed punching. IPv4 therefore
 * matches within one /24 - the pools observed in the field stay inside one - while IPv6
 * stays strict. The packet still has to carry our tunnel id, and the underlay handshake
 * authenticates the peer, so a stranger gains nothing but a probe. */
static int peer_host_matches(const op_addr *from, const op_addr *peer) {
    if (same_host(from, peer))
        return 1;
    if (op_addr_family(from) != AF_INET || op_addr_family(peer) != AF_INET)
        return 0;
    uint32_t a = ntohl(from->u.in.sin_addr.s_addr);
    uint32_t b = ntohl(peer->u.in.sin_addr.s_addr);
    return (a & 0xFFFFFF00u) == (b & 0xFFFFFF00u);
}
static void udp_punch_commit(fastp2p_client *c, int ti, unsigned slot, const op_addr *from,
                             json_object *message, uint64_t now) {
    tunnel *t = &c->tunnels[ti];
    op_socket fd = slot ? t->udp_candidates[slot - 1] : t->fd;
    if (slot) {
        op_close(t->fd);
        t->fd = fd;
        t->udp_candidates[slot - 1] = -1;
        t->local_port = socket_port(fd);
        emit(c, FASTP2P_EVENT_TUNNEL, t->id, 0, "UDP punch selected another local socket");
    }
    close_udp_candidates(t);
    t->udp_sub0_seen = 0;
    t->udp_sub1_seen = 0;
    t->remote_port = op_addr_port(from);
    op_addr_copy(&t->peer_addr, from);
    udp_packet(t->fd, from, 4, 1, message);
    if (t->udp_dual_punch || t->udp_punch_order)
        udp_packet(t->fd, from, 4, 2, message);
    if (t->transport == FASTP2P_TRANSPORT_QUIC) {
        t->udp_punch_ack_until = now + UDP_PUNCH_ACK_WINDOW;
        t->punch_next = now + 50 * MS;
    }
    if (t->transport == FASTP2P_TRANSPORT_QUIC && !t->lan && !t->relay_wait &&
        t->family == OP_FAM_V4 && t->udp_punch_kind == 1)
        c->udp_easy_fail_streak = 0;
    /* Either role now has the peer's real endpoint, so the underlay (QUIC or
     * TCP) can start: the sender opens the handshake towards it. */
    start_underlay(c, ti);
}
static void read_udp_punch(fastp2p_client *c, int ti, op_addr peer, json_object *message, uint64_t now) {
    tunnel *t = &c->tunnels[ti];
    for (unsigned slot = 0; slot <= t->udp_candidate_count; ++slot) {
        op_socket fd = slot ? t->udp_candidates[slot - 1] : t->fd;
        for (int k = 0; k < 8; ++k) {
            uint8_t data[1024];
            op_addr from = {0};
            from.len = (op_socklen)sizeof(from.u.storage);
            op_ssize n = op_recvfrom(fd, data, sizeof(data), MSG_DONTWAIT, &from.u.sa, &from.len);
            if (n < 0)
                break;
            op_addr_normalize(&from);
            if (peer_is_local(&from)) {
                int self_sock = 0;
                for (unsigned check = 0; check <= t->udp_candidate_count; ++check) {
                    op_socket sfd = check ? t->udp_candidates[check - 1] : t->fd;
                    op_addr self_addr;
                    if (sfd >= 0 && !op_addr_socketname(sfd, &self_addr) &&
                        op_addr_equal(&self_addr, &from) &&
                        op_addr_port(&self_addr) == op_addr_port(&from)) {
                        self_sock = 1;
                        break;
                    }
                }
                if (self_sock)
                    continue;
            }
            ++t->punch_rx_total;
            if (!t->punch_rx_logged) {
                /* Logged before any filter, so "arrived but rejected" is visible: that
                 * is a different bug from "nothing arrived", and the two used to look
                 * identical. */
                t->punch_rx_logged = 1;
                char note[200], text[OP_ADDR_TEXT];
                op_addr_text(&from, text, sizeof(text));
                snprintf(note, sizeof(note),
                         "punch rx: %zu bytes from %s:%u (peer %s:%u) main=%u sub=%u",
                         (size_t)n, text, (unsigned)op_addr_port(&from), t->ip,
                         (unsigned)t->remote_port, n >= 6 ? (unsigned)op_u16(data + 4) : 0,
                         n >= 8 ? (unsigned)op_u16(data + 6) : 0);
                emit(c, FASTP2P_EVENT_TUNNEL, t->id, 0, note);
            }
            if (t->transport == FASTP2P_TRANSPORT_QUIC && n >= 1200 && (data[0] & 0x80) &&
                udp_peer_addr_matches(t, &from, &peer)) {
                blade_affinity_note(c, t->peer_id, &from, now);
                udp_punch_commit(c, ti, slot, &from, message, now);
                return;
            }
            if (n < 8 || op_u32(data) != (uint32_t)(n - 8) || op_u16(data + 4) != 4 ||
                !udp_peer_addr_matches(t, &from, &peer))
                continue;
            if (!op_addr_equal(&from, &peer)) {
                /* Learn the port the peer really uses towards us and answer that: its
                 * NAT opened exactly this endpoint when the packet left. */
                uint16_t seen = op_addr_port(&from);
                uint16_t advertised = op_addr_port(&peer);
                char text[OP_ADDR_TEXT];
                op_addr_text(&from, text, sizeof(text));
                op_addr_set_port(&peer, seen);
                t->peer_addr = from;
                if (t->family >= 0)
                    t->remote_ports[t->family] = seen;
                if (!t->udp_seen_logged) {
                    char note[192];
                    t->udp_seen_logged = 1;
                    snprintf(note, sizeof(note),
                             "peer UDP punch source seen %s (advertised %u); answering it",
                             text, (unsigned)advertised);
                    emit(c, FASTP2P_EVENT_TUNNEL, t->id, 0, note);
                }
            }
            uint16_t sub = op_u16(data + 6);
            /* sub=0 probe, sub=1 ack, sub=2 ICE-style nomination from a committed peer. */
            if (sub > 2)
                continue;
            json_object *reply = op_json(data + 8, (size_t)n - 8);
            uint64_t id = op_integer(reply, "id");
            if (reply)
                json_object_put(reply);
            if (id != t->id)
                continue;
            blade_affinity_note(c, t->peer_id, &from, now);

            if (sub == 0 && t->udp_punch_role == UDP_PUNCH_RECEIVE && t->udp_candidate_count > 0) {
                udp_packet(fd, &from, 4, 1, message);
                if (!t->udp_sub0_seen) {
                    t->udp_sub0_seen = 1;
                    t->udp_sub0_slot = slot;
                    op_addr_copy(&t->udp_sub0_from, &from);
                    t->udp_sub0_at = now;
                }
                continue;
            }
            if (sub == 1 && !t->initiator && t->udp_dual_punch &&
                t->udp_punch_role == UDP_PUNCH_RECEIVE && t->udp_candidate_count > 0) {
                /* Controlled multi-socket receiver: record the sub=1 slot and hold the
                 * candidate wall briefly for Controlling Initiator's sub=2 nomination. */
                udp_packet(fd, &from, 4, 1, message);
                t->udp_sub0_seen = 1;
                t->udp_sub1_seen = 1;
                t->udp_sub0_slot = slot;
                op_addr_copy(&t->udp_sub0_from, &from);
                t->udp_sub0_at = now;
                continue;
            }
            udp_punch_commit(c, ti, slot, &from, message, now);
            return;
        }
    }
    {
        uint64_t wait_budget = t->udp_sub1_seen ? UDP_PUNCH_NOMINATE_WAIT : UDP_PUNCH_CONFIRM_WAIT;
        if (t->udp_sub0_seen && t->udp_sub0_slot <= t->udp_candidate_count &&
            now >= t->udp_sub0_at + wait_budget) {
            udp_punch_commit(c, ti, t->udp_sub0_slot, &t->udp_sub0_from, message, now);
        }
    }
}

static void send_udp_candidate_blades(const tunnel *t, const op_addr *peer,
                                      json_object *message, uint64_t now, int include_primary) {
    if (!t->peer_udp_blade_count)
        return;
    double elapsed_b = (t->peer_udp_blades_at && now > t->peer_udp_blades_at)
                           ? (double)(now - t->peer_udp_blades_at) / (double)NS
                           : 0.0;
    for (unsigned i = 0; i < t->udp_candidate_count; ++i) {
        unsigned bi = (i + (unsigned)t->sym_sprayed) % t->peer_udp_blade_count;
        op_addr bdst = t->peer_udp_blades[bi].addr;
        uint16_t bport = udp_blade_center_port(&t->peer_udp_blades[bi], elapsed_b);
        op_addr_set_port(&bdst, bport);
        if (!same_host(&bdst, peer) || bport != op_addr_port(peer))
            udp_packet(t->udp_candidates[i], &bdst, 4, 0, message);
    }
    if (include_primary) {
        for (unsigned bi = 0; bi < t->peer_udp_blade_count; ++bi) {
            op_addr bdst = t->peer_udp_blades[bi].addr;
            uint16_t bport = udp_blade_center_port(&t->peer_udp_blades[bi], elapsed_b);
            op_addr_set_port(&bdst, bport);
            if (!same_host(&bdst, peer) || bport != op_addr_port(peer))
                udp_packet(t->fd, &bdst, 4, 0, message);
        }
    }
}
static int udp_dual_seq_eligible(const fastp2p_client *c, const tunnel *t) {
    if (!c || !t || t->lan || t->relay_wait || t->family != OP_FAM_V4)
        return 0;
    if (t->own_udp_split_eim || t->peer_udp_split_eim)
        return 0;
    if (peer_is_local(&t->peer_addr) || t->udp_pool_blade_count > 0 || t->peer_udp_blade_count > 0)
        return 0;
    if ((t->udp_own_pba_hi > t->udp_own_pba_lo &&
         (unsigned)(t->udp_own_pba_hi - t->udp_own_pba_lo + 1u) <= 512u) ||
        (t->peer_udp_pba_hi > t->peer_udp_pba_lo &&
         (unsigned)(t->peer_udp_pba_hi - t->peer_udp_pba_lo + 1u) <= 512u))
        return 0;
    if (t->sym_base < 1024u || t->sym_count < 4u || t->udp_punch_kind <= 0 || t->udp_peer_kind <= 0)
        return 0;
    int own_seq = (c->nat[OP_FAM_V4].type == NAT_EASY_SYM_INC ||
                   c->nat[OP_FAM_V4].type == NAT_EASY_SYM_DEC ||
                   t->own_sym_dual_seq);
    int peer_seq = (!t->sym_split || t->sym_dual_seq);
    if (!own_seq || !peer_seq)
        return 0;
    return t->own_sym_dual_seq || t->sym_dual_seq;
}
static unsigned udp_dual_seq_build_pass(const tunnel *t, unsigned pass, uint64_t now,
                                        uint16_t *out, unsigned cap) {
    if (!t || !out || !t->sym_base)
        return 0;
    int dir = t->sym_up ? 1 : -1;
    double elapsed_s = (t->peer_udp_learned_at && now > t->peer_udp_learned_at)
                           ? (double)(now - t->peer_udp_learned_at) / (double)NS
                           : 0.0;
    if (elapsed_s > 6.0)
        elapsed_s = 6.0;
    int32_t rate_shift = (int32_t)((double)t->peer_udp_rate * elapsed_s + 0.5);
    if (t->peer_udp_seq_q_count >= 3u || t->peer_udp_addr_only) {
        uint16_t qs[DQ_QUEUE_MAX];
        unsigned qn = 0;
        if (t->peer_udp_seq_q_count > 0u) {
            for (unsigned i = 0; i < t->peer_udp_seq_q_count && qn < DQ_QUEUE_MAX; ++i)
                if (t->peer_udp_seq_q[i] >= 1024u)
                    qs[qn++] = t->peer_udp_seq_q[i];
        }
        if (!qn) {
            qs[qn++] = t->sym_base;
            uint16_t alt = t->sym_seq_alt ? t->sym_seq_alt : t->sym_alt_base;
            if (alt >= 1024u && alt != t->sym_base)
                qs[qn++] = alt;
        }
        int has_lo = 0, has_hi = 0;
        for (unsigned i = 0; i < qn; ++i) {
            if (qs[i] < 32768u)
                has_lo = 1;
            else
                has_hi = 1;
        }
        int half_wrap = has_hi ? ((has_lo && qn >= 3u) ? 2 : 0) : 1;
        unsigned pass_budget = UDP_DUAL_SEQ_BLOCKS * UDP_DUAL_SEQ_HALF * 2u;
        if (pass_budget > cap)
            pass_budget = cap;
        unsigned per_q = pass_budget / qn;
        if (per_q < 16u)
            per_q = 16u;
        unsigned n = 0;
        for (unsigned s = 0; s < per_q && n < cap; ++s) {
            for (unsigned qi = 0; qi < qn && n < cap; ++qi) {
                int32_t off;
                if (t->peer_udp_addr_only) {
                    /* Peer is 3-tuple ADM (e.g. 58.220.188.10): its outbound spray from t->fd
                     * consumes 0 extra ports, so sweep concentric bands around rate_shift! */
                    if (pass == 0u)
                        off = -24 + (int32_t)s;
                    else if (pass == 1u)
                        off = (s < per_q / 2u) ? (-24 - 1 - (int32_t)s)
                                               : (-24 + (int32_t)per_q + (int32_t)(s - per_q / 2u));
                    else
                        off = -48 + (int32_t)(((pass - 2u) * (per_q / 2u)) + s);
                } else {
                    int32_t self_shift = (int32_t)((pass * pass_budget) / qn);
                    int32_t step = t->initiator ? (int32_t)(1u + s)
                                                : (int32_t)(per_q - s);
                    off = self_shift - 16 + step;
                }
                out[n++] = tcp_dq_project_port(qs[qi], dir * (rate_shift + off), half_wrap);
            }
        }
        return n;
    }
    uint16_t q0 = t->sym_base;
    uint16_t q1 = t->sym_seq_alt ? t->sym_seq_alt : (t->sym_alt_base ? t->sym_alt_base : q0);
    unsigned peer_queues = (q1 != q0) ? 2u : 1u;
    int half_wrap = (q0 < 32768u && q1 < 32768u) ? 1 : 0;
    int32_t back = peer_queues == 2u ? 16 : 32;
    unsigned block_pkts = UDP_DUAL_SEQ_HALF * 2u;
    unsigned pass_pkts = UDP_DUAL_SEQ_BLOCKS * block_pkts;
    unsigned n = 0;
    for (unsigned b = 0; b < UDP_DUAL_SEQ_BLOCKS && n < cap; ++b) {
        unsigned g = pass * UDP_DUAL_SEQ_BLOCKS + b;
        int32_t self_shift = (int32_t)((pass * pass_pkts + b * block_pkts) / peer_queues);
        uint16_t b0 = tcp_dq_project_port(q0, dir * (rate_shift + self_shift - back), half_wrap);
        uint16_t b1 = tcp_dq_project_port(q1, dir * (rate_shift + self_shift - back), half_wrap);
        if (peer_queues == 2u) {
            unsigned q_swap = t->initiator ? ((g >> 1) & 1u) : ((g >> 2) & 1u);
            unsigned par = t->initiator ? 0u : (g & 1u);
            uint16_t first_q = q_swap ? b1 : b0;
            uint16_t second_q = q_swap ? b0 : b1;
            for (unsigned s = 0; s < UDP_DUAL_SEQ_HALF && n + 1u < cap; ++s) {
                int32_t step = t->initiator ? (int32_t)(1u + s)
                                            : (int32_t)(UDP_DUAL_SEQ_HALF - s + par);
                out[n++] = tcp_dq_project_port(first_q, dir * step, half_wrap);
                out[n++] = tcp_dq_project_port(second_q, dir * step, half_wrap);
            }
        } else {
            unsigned par = t->initiator ? 0u : (g & 1u);
            for (unsigned k = 0; k < block_pkts && n < cap; ++k) {
                int32_t step = t->initiator ? (int32_t)(1u + k)
                                            : (int32_t)(block_pkts - k + par);
                out[n++] = tcp_dq_project_port(b0, dir * step, half_wrap);
            }
        }
    }
    return n;
}
#define UDP_PBA_MULTISEQ_SUBPASSES 5u
#define UDP_PBA_MULTISEQ_SUB_GAP (440 * MS)
#define UDP_PBA_MULTISEQ_RX_ROTS 3u
#define UDP_PBA_MULTISEQ_TX_ROTS 4u

static int udp_pba_is_compact(uint16_t lo, uint16_t hi) {
    if (lo < 1024u || hi <= lo)
        return 0;
    unsigned span = (unsigned)(hi - lo + 1u);
    return span >= 64u && span <= 512u;
}
static unsigned udp_collect_sorted_seq_queues(const uint16_t *src, unsigned src_n,
                                              uint16_t base, uint16_t alt,
                                              uint16_t out[4]) {
    unsigned qn = 0;
    for (unsigned i = 0; i < src_n && qn < 4u; ++i) {
        uint16_t p = src[i];
        if (p < 1024u)
            continue;
        int dup = 0;
        for (unsigned k = 0; k < qn; ++k)
            if (abs((int)p - (int)out[k]) < SYM_WINDOW_HARD) {
                dup = 1;
                break;
            }
        if (!dup)
            out[qn++] = p;
    }
    if (!qn && base >= 1024u) {
        out[qn++] = base;
        if (alt >= 1024u && abs((int)alt - (int)base) >= SYM_WINDOW_HARD)
            out[qn++] = alt;
    }
    for (unsigned i = 1; i < qn; ++i) {
        uint16_t v = out[i];
        unsigned j = i;
        while (j > 0 && out[j - 1] > v) {
            out[j] = out[j - 1];
            --j;
        }
        out[j] = v;
    }
    return qn;
}
static void udp_pba_multiseq_plan(unsigned qn, unsigned pba_span, int peer_adm,
                                  unsigned *slots_per_q_out, unsigned *band_stride_out,
                                  unsigned *steps_per_q_out) {
    if (qn < 1u)
        qn = 1u;
    if (qn > 4u)
        qn = 4u;
    unsigned slots = pba_span <= 64u ? 5u : (pba_span <= 128u ? 7u : 10u);
    *slots_per_q_out = slots;
    if (peer_adm) {
        *band_stride_out = 0u;
        *steps_per_q_out = 64u;
    } else {
        *band_stride_out = 72u;
        *steps_per_q_out = qn == 1u ? 96u : (qn * 72u + 16u);
    }
}
static unsigned udp_seq_active_card_queues(const uint16_t *qs, unsigned qn) {
    unsigned n_lo = 0, n_hi = 0;
    for (unsigned i = 0; i < qn; ++i) {
        if (qs[i] < 32768u)
            ++n_lo;
        else
            ++n_hi;
    }
    if (n_lo && n_hi)
        return n_lo > n_hi ? n_lo : n_hi;
    return qn ? qn : 1u;
}
static uint16_t udp_pba_tip_advance(uint16_t pba_lo, uint16_t pba_hi, uint16_t tip,
                                    int half_wrap, unsigned add) {
    if (pba_hi <= pba_lo || tip < pba_lo || tip > pba_hi)
        return tcp_port_wrap_add(tip, (int32_t)add);
    uint32_t span = (uint32_t)pba_hi - (uint32_t)pba_lo + 1u;
    if (half_wrap && span >= 128u) {
        uint32_t half = span / 2u;
        uint16_t mid = (uint16_t)((uint32_t)pba_lo + half);
        if (tip >= mid)
            return (uint16_t)((uint32_t)mid + (((uint32_t)(tip - mid) + add) % half));
        return (uint16_t)((uint32_t)pba_lo + (((uint32_t)(tip - pba_lo) + add) % half));
    }
    return (uint16_t)((uint32_t)pba_lo + (((uint32_t)(tip - pba_lo) + add) % span));
}
static void tick_udp_punch(fastp2p_client *c, int ti, uint64_t now) {
    tunnel *t = &c->tunnels[ti];
    if (!t->punch_logged) {
        /* One line per tunnel, before the first packet: without it a pair that never
         * sends anything is indistinguishable from one whose packets are dropped, and
         * that is exactly what a NAT1 vs NAT4 failure used to look like. */
        t->punch_logged = 1;
        char note[200], where[OP_ADDR_TEXT + 8];
        where[0] = 0;
        if (!t->peer_addr.len)
            snprintf(where, sizeof(where), "none");
        else
            op_addr_text(&t->peer_addr, where, sizeof(where));
        snprintf(note, sizeof(note),
                 "punch %s: role=%s peer=%s peerWindow=%u%s%s%s ownWindow=%d blades=%u peerBlades=%u",
                 t->mode, t->udp_punch_role == UDP_PUNCH_SEND ? "send"
                          : t->udp_punch_role == UDP_PUNCH_RECEIVE ? "receive" : "legacy",
                 where, (unsigned)t->sym_count,
                 t->udp_peer_kind == 2 ? " split" : "",
                 t->sym_up ? " up" : " down",
                 t->udp_punch_order ? " ordered" : "", t->udp_punch_kind,
                 t->udp_pool_blade_count, t->peer_udp_blade_count);
        emit(c, FASTP2P_EVENT_TUNNEL, t->id, 0, note);
    }
    int pba_grid = udp_both_pba_birthday(t) && !peer_is_local(&t->peer_addr);
    int dual_cross_seq = udp_dual_seq_eligible(c, t);
    int hashed_cross_sync = t->udp_punch_role == UDP_PUNCH_SEND &&
                            t->udp_punch_kind == 2 && t->own_sym_dual_seq &&
                            t->udp_peer_kind == 2 && t->peer_udp_dest_hashed &&
                            !t->udp_own_addr_only && t->peer_udp_hashed_pool_count >= 2u &&
                            t->udp_pool_blade_count == 0 && !t->lan && !peer_is_local(&t->peer_addr);
    int multiseq_pba_sync = !pba_grid && !dual_cross_seq &&
                            t->udp_punch_role == UDP_PUNCH_SEND &&
                            t->udp_punch_kind == 2 && t->own_sym_dual_seq &&
                            t->udp_peer_kind == 2 && !t->peer_udp_dest_hashed &&
                            udp_pba_is_compact(t->peer_udp_pba_lo, t->peer_udp_pba_hi) &&
                            t->udp_pool_blade_count == 0 && t->peer_udp_blade_count == 0 &&
                            !t->lan && !peer_is_local(&t->peer_addr);
    if (t->udp_punch_role == UDP_PUNCH_SEND && !pba_grid && !dual_cross_seq &&
        !hashed_cross_sync && !multiseq_pba_sync &&
        !t->udp_punch_ready && now - t->punch_started < UDP_PUNCH_READY_WAIT)
        return;
    op_addr peer = t->peer_addr;
    json_object *message = json_object_new_object();
    op_ju(message, "id", t->id);
    int first = !t->punch_next;
    if (now >= t->punch_next) {
        /* Hard Invariant 3: keep Round 0 100% untouched; only in retry rounds (round >= 1)
         * with a confirmed private/CGN hop do we emit 2 low-TTL warmup packets ahead of
         * the normal-TTL burst and immediately restore default IP_TTL. */
        if (first && t->punch_round >= 1u && c->cgn_hop_calibrated && c->cgn_hop_dist >= 2u &&
            t->family == OP_FAM_V4 && !t->lan && !peer_is_local(&peer) &&
            fastp2p_env_enabled("FASTP2P_UDP_TTL_WARMUP", 1)) {
            int orig_ttl = (int)socket_default_ip_ttl(t->fd);
            int warm_ttl = tcp_punch_open_ttl_safe(c, t, 1);
            if (warm_ttl >= 2 && warm_ttl < orig_ttl && !op_set_ip_ttl(t->fd, warm_ttl)) {
                uint16_t base_p = t->sym_base >= 1024u ? t->sym_base : op_addr_port(&peer);
                if (base_p < 1024u)
                    base_p = 40000u;
                for (unsigned wi = 0; wi < 2u; ++wi) {
                    op_addr wdst = peer;
                    uint16_t wp = (uint16_t)(base_p ^ wi);
                    if (wp < 1024u)
                        wp = (uint16_t)(1024u + wi);
                    op_addr_set_port(&wdst, wp);
                    udp_packet(t->fd, &wdst, 4, 0, message);
                }
                (void)op_set_ip_ttl(t->fd, orig_ttl);
            }
        }
        int predict_first = 0;
        int skip_raw_peer = 0;
        if (pba_grid) {
            unsigned own_b = (unsigned)(t->udp_own_pba_hi - t->udp_own_pba_lo + 1u);
            unsigned peer_b = (unsigned)(t->peer_udp_pba_hi - t->peer_udp_pba_lo + 1u);
            unsigned max_b = own_b > peer_b ? own_b : peer_b;
            unsigned grid_socks = 0, grid_ports = 0, grid_rounds = 0;
            udp_pba_grid_plan(max_b, &grid_socks, &grid_ports, &grid_rounds);
            if (first && grid_socks > 1u) {
                int busy = peer_heavy_spray_active(c, ti);
                unsigned want = busy ? (grid_socks / 2u) : (grid_socks - 1u);
                open_udp_candidates_capped(c, t, want, UDP_BIRTHDAY_CLIENT_ARRAY);
            }
            if ((unsigned)t->sym_sprayed < grid_rounds && now >= t->sym_spray_at) {
                unsigned pass = (unsigned)t->sym_sprayed++;
                t->sym_spray_at = now + UDP_BIRTHDAY_SPRAY_GAP;
                unsigned total_socks = t->udp_candidate_count + 1u;
                unsigned sent = 0;
                for (unsigned s = 0; s < total_socks; ++s) {
                    op_socket sfd = s == 0 ? t->fd : t->udp_candidates[s - 1u];
                    for (unsigned k = 0; k < grid_ports; ++k) {
                        uint16_t port = udp_pba_grid_port(t, s, pass, k, total_socks,
                                                          grid_rounds, grid_ports);
                        op_addr dst = peer;
                        op_addr_set_port(&dst, port);
                        if (!udp_packet(sfd, &dst, 4, 0, message))
                            ++sent;
                    }
                }
                c->udp_prev_self_pkts += sent;
                char bnote[192];
                snprintf(bnote, sizeof(bnote),
                         "UDP punch PBAxPBA 2D grid: %u packets (%u socks x %u ports, pass %u/%u)",
                         sent, total_socks, grid_ports, pass + 1u, grid_rounds);
                emit(c, FASTP2P_EVENT_TUNNEL, t->id, 0, bnote);
            } else {
                udp_packet(t->fd, &peer, 4, 0, message);
            }
        } else if (dual_cross_seq) {
            if ((unsigned)t->sym_sprayed < UDP_DUAL_SEQ_PASSES && now >= t->sym_spray_at) {
                unsigned pass = (unsigned)t->sym_sprayed++;
                t->sym_spray_at = now + UDP_BIRTHDAY_SPRAY_GAP;
                uint16_t ports[UDP_DUAL_SEQ_BLOCKS * UDP_DUAL_SEQ_HALF * 2u];
                unsigned np = udp_dual_seq_build_pass(t, pass, now, ports,
                                                      (unsigned)(sizeof(ports) / sizeof(ports[0])));
                unsigned sent = 0;
                for (unsigned k = 0; k < np; ++k) {
                    op_addr dst = peer;
                    op_addr_set_port(&dst, ports[k]);
                    if (!udp_packet(t->fd, &dst, 4, 0, message))
                        ++sent;
                }
                c->udp_prev_self_pkts += sent;
                uint16_t q1 = t->sym_seq_alt ? t->sym_seq_alt : t->sym_alt_base;
                char bnote[200];
                snprintf(bnote, sizeof(bnote),
                         "UDP punch 2x2 dual-seq cross sweep: %u packets (%s, peer %u/%u, rate %u/s, pass %u/%u)",
                         sent, t->initiator ? "asc" : "desc",
                         (unsigned)t->sym_base, (unsigned)q1, t->peer_udp_rate,
                         pass + 1u, UDP_DUAL_SEQ_PASSES);
                emit(c, FASTP2P_EVENT_TUNNEL, t->id, 0, bnote);
            } else if ((unsigned)t->sym_sprayed >= UDP_DUAL_SEQ_PASSES) {
                udp_packet(t->fd, &peer, 4, 0, message);
            }
        } else {
        int blade_comb = t->udp_punch_role == UDP_PUNCH_SEND && t->peer_udp_blade_count > 0;
        int blade_sym_tx = blade_comb && t->udp_punch_kind > 0;
        int cone_multiseq_tx = !blade_comb && t->udp_punch_role == UDP_PUNCH_SEND &&
                               !t->udp_punch_kind && t->sym_dual_seq && t->sym_base >= 1024u &&
                               !t->lan && !peer_is_local(&peer);
        int split_eim_multiseq_tx = !blade_comb && t->udp_punch_role == UDP_PUNCH_SEND &&
                                    t->own_udp_split_eim && !t->peer_udp_split_eim &&
                                    t->sym_dual_seq && t->sym_base >= 1024u &&
                                    !t->lan && !peer_is_local(&peer);
        int split_eim_pair_tx = !blade_comb && t->udp_punch_role == UDP_PUNCH_SEND &&
                                t->own_udp_split_eim && t->peer_udp_split_eim &&
                                t->peer_udp_split_eim_count > 0u &&
                                !t->lan && !peer_is_local(&peer);
        int cone_dyadic_comb_tx = !blade_comb && !cone_multiseq_tx &&
                                  !split_eim_multiseq_tx && !split_eim_pair_tx &&
                                  t->udp_punch_role == UDP_PUNCH_SEND &&
                                  (!t->udp_punch_kind || t->own_udp_split_eim) &&
                                  !t->peer_udp_split_eim && t->udp_peer_kind == 2 &&
                                  t->peer_udp_dest_hashed &&
                                  !t->lan && !peer_is_local(&peer);
        int multiseq_hashed_tx = !blade_comb && !cone_multiseq_tx && !cone_dyadic_comb_tx &&
                                 !split_eim_multiseq_tx && !split_eim_pair_tx &&
                                 t->udp_punch_role == UDP_PUNCH_SEND &&
                                 t->udp_punch_kind == 2 && t->own_sym_dual_seq &&
                                 t->udp_peer_kind == 2 && t->peer_udp_dest_hashed &&
                                 t->udp_pool_blade_count == 0 &&
                                 !t->lan && !peer_is_local(&peer);
        int multiseq_pba_tx = !blade_comb && !cone_multiseq_tx && !cone_dyadic_comb_tx &&
                              !split_eim_multiseq_tx && !split_eim_pair_tx &&
                              !multiseq_hashed_tx && multiseq_pba_sync;
        int birthday_tx = !blade_comb && !cone_multiseq_tx && !cone_dyadic_comb_tx &&
                          !split_eim_multiseq_tx && !split_eim_pair_tx &&
                          !multiseq_hashed_tx && !multiseq_pba_tx &&
                          t->udp_punch_role == UDP_PUNCH_SEND &&
                          t->udp_peer_kind == 2 && !t->lan && !peer_is_local(&peer);
        int birthday_dual_tx = birthday_tx && t->udp_punch_kind == 2 && t->sym_split &&
                               t->udp_pool_blade_count == 0;
        int split_eim_rx = t->udp_punch_role == UDP_PUNCH_RECEIVE &&
                           t->peer_udp_split_eim && t->peer_udp_split_eim_count > 0u &&
                           !t->lan && !peer_is_local(&peer);
        int birthday_rx = t->udp_punch_role == UDP_PUNCH_RECEIVE &&
                          t->udp_punch_kind == 2 && t->udp_pool_blade_count == 0 &&
                          !t->lan && !peer_is_local(&peer);
        int own_compact_udp_pba = udp_pba_is_compact(t->udp_own_pba_lo, t->udp_own_pba_hi) &&
                                  !c->udp_dest_hashed;
        int hashed_multiseq_rx = birthday_rx && !split_eim_rx && !own_compact_udp_pba &&
                                 (c->udp_dest_hashed || t->own_udp_escalated) &&
                                 !t->own_sym_dual_seq && t->sym_dual_seq &&
                                 t->sym_base >= 1024u && t->peer_udp_blade_count == 0;
        int pba_multiseq_rx = birthday_rx && !split_eim_rx && !hashed_multiseq_rx &&
                              own_compact_udp_pba && !t->own_sym_dual_seq && t->sym_dual_seq &&
                              t->sym_base >= 1024u && t->peer_udp_blade_count == 0;
        int hashed_rx_cross_lead = hashed_multiseq_rx && !t->peer_udp_addr_only &&
                                   t->own_udp_hashed_pool_count >= 2u;
        int hashed_tx_cross_lead = multiseq_hashed_tx && !t->udp_own_addr_only &&
                                   t->peer_udp_hashed_pool_count >= 2u;
        unsigned hashed_rx_cross_n = hashed_rx_cross_lead ? UDP_HASHED_CROSS_PASSES : 0u;
        unsigned hashed_tx_cross_n = hashed_tx_cross_lead ? UDP_HASHED_CROSS_PASSES : 0u;
        int birthday_sym_rx = birthday_rx && !split_eim_rx && !hashed_multiseq_rx && !pba_multiseq_rx &&
                              t->sym_count > 0 && !t->sym_split;
        int birthday_dual_rx = birthday_rx && !split_eim_rx && !hashed_multiseq_rx && !pba_multiseq_rx &&
                               t->sym_count > 0 && t->sym_split &&
                               t->udp_peer_kind == 2 && t->peer_udp_blade_count == 0;
        int blade_sym_rx = !split_eim_rx && t->udp_punch_role == UDP_PUNCH_RECEIVE &&
                           t->udp_pool_blade_count > 0 &&
                           t->sym_count > 0 && !t->lan && !peer_is_local(&peer);
        unsigned sym_rounds = split_eim_rx       ? 6u
                            : birthday_sym_rx    ? udp_birthday_sym_bands(t->sym_count)
                            : hashed_multiseq_rx ? (t->peer_udp_addr_only
                                                        ? UDP_HASHED_MULTISEQ_RX_ROUNDS
                                                        : (hashed_rx_cross_n + UDP_HASHED_MULTISEQ_APDM_RX_ROUNDS))
                            : pba_multiseq_rx    ? (UDP_PBA_MULTISEQ_RX_ROTS * UDP_PBA_MULTISEQ_SUBPASSES)
                            : birthday_dual_rx   ? (own_compact_udp_pba ? 3u : UDP_BIRTHDAY_SPRAY_ROUNDS)
                            : blade_sym_rx       ? (t->udp_pool_degraded ? UDP_BLADE_SYM_DEGRADED_ROUNDS
                                                                         : UDP_BLADE_SYM_SPRAY_ROUNDS)
                                                 : SYM_SPRAY_ROUNDS;
        unsigned multi_pba_extra = 0u;
        if (t->peer_udp_pba_hi <= t->peer_udp_pba_lo &&
            fastp2p_env_enabled("FASTP2P_HYBRID_PBA_PASS", 1) &&
            t->peer_udp_multi_pba_count >= 2u && t->peer_udp_multi_pba_count <= 4u) {
            unsigned mspan = 0u;
            for (unsigned b = 0; b < t->peer_udp_multi_pba_count; ++b)
                mspan += (unsigned)(t->peer_udp_multi_pba_hi[b] - t->peer_udp_multi_pba_lo[b] + 1u);
            multi_pba_extra = mspan <= 512u ? mspan : 512u;
        }
        unsigned birthday_extra_passes = (!t->udp_punch_kind && t->punch_round < 2u && multi_pba_extra > 0u)
                                             ? ((multi_pba_extra + UDP_BIRTHDAY_SLOTS_PER_PASS - 1u) /
                                                UDP_BIRTHDAY_SLOTS_PER_PASS)
                                             : 0u;
        unsigned dyadic_extra = (t->punch_round < 3u) ? multi_pba_extra : 0u;
        unsigned cone_dyadic_total = UDP_DYADIC_COMB_TOTAL + dyadic_extra;
        unsigned cone_dyadic_passes = UDP_DYADIC_COMB_PASSES +
                                      ((dyadic_extra + UDP_DYADIC_COMB_SLOTS - 1u) / UDP_DYADIC_COMB_SLOTS);
        unsigned blade_subs = blade_sym_tx ? UDP_BLADE_SYM_SUBBURSTS : UDP_BLADE_SUBBURSTS;
        unsigned blade_rounds = (blade_sym_tx ? UDP_BLADE_SYM_SPRAY_ROUNDS : UDP_BLADE_SPRAY_ROUNDS) * blade_subs;
        unsigned birthday_rounds = t->udp_punch_kind ? UDP_BIRTHDAY_SYM_SPRAY_ROUNDS
                                                     : (UDP_BIRTHDAY_SPRAY_ROUNDS + birthday_extra_passes);
        int burst = !blade_comb && !cone_multiseq_tx && !cone_dyadic_comb_tx &&
                    !split_eim_multiseq_tx && !split_eim_pair_tx &&
                    !multiseq_hashed_tx && !multiseq_pba_tx && !birthday_tx &&
                    (t->sym_count || split_eim_rx) &&
                    (unsigned)t->sym_sprayed < sym_rounds && now >= t->sym_spray_at;
        int cone_multiseq_burst = cone_multiseq_tx &&
                                  (unsigned)t->sym_sprayed < UDP_CONE_MULTISEQ_PASSES &&
                                  now >= t->sym_spray_at;
        int split_eim_multiseq_burst = split_eim_multiseq_tx &&
                                       (unsigned)t->sym_sprayed < 8u &&
                                       now >= t->sym_spray_at;
        int split_eim_pair_burst = split_eim_pair_tx &&
                                   (unsigned)t->sym_sprayed < 8u &&
                                   now >= t->sym_spray_at;
        int cone_dyadic_burst = cone_dyadic_comb_tx &&
                                (unsigned)t->sym_sprayed < cone_dyadic_passes &&
                                now >= t->sym_spray_at;
        int multiseq_hashed_burst = multiseq_hashed_tx &&
                                    (unsigned)t->sym_sprayed < (hashed_tx_cross_n + UDP_HASHED_MULTISEQ_TX_PASSES) &&
                                    now >= t->sym_spray_at;
        int multiseq_pba_burst = multiseq_pba_tx &&
                                 (unsigned)t->sym_sprayed < (UDP_PBA_MULTISEQ_TX_ROTS * UDP_PBA_MULTISEQ_SUBPASSES) &&
                                 now >= t->sym_spray_at;
        int blade_burst = blade_comb && (unsigned)t->sym_sprayed < blade_rounds &&
                          now >= t->sym_spray_at;
        int birthday_burst = birthday_tx && (unsigned)t->sym_sprayed < birthday_rounds &&
                             now >= t->sym_spray_at;
        skip_raw_peer = (split_eim_rx && burst) ||
                            (split_eim_pair_tx && split_eim_pair_burst) ||
                            (pba_multiseq_rx && (unsigned)t->sym_sprayed < sym_rounds) ||
                            (multiseq_pba_tx &&
                             (unsigned)t->sym_sprayed < (UDP_PBA_MULTISEQ_TX_ROTS * UDP_PBA_MULTISEQ_SUBPASSES));
        /* Sending to the observed port first can spend the very next mapping
         * that a peer with a predictable allocator expects us to use. */
        predict_first = (burst || blade_burst || hashed_tx_cross_lead || pba_multiseq_rx || multiseq_pba_tx) &&
                        t->udp_punch_role &&
                        (!t->sym_split || split_eim_rx || hashed_rx_cross_lead || hashed_tx_cross_lead ||
                         pba_multiseq_rx || multiseq_pba_tx);
        if (!predict_first && !skip_raw_peer)
            udp_packet(t->fd, &peer, 4, 0, message);
        if (first && split_eim_pair_tx)
            open_udp_candidates_capped(c, t, 8u, UDP_PUNCH_CLIENT_ARRAY);
        if (first && birthday_dual_tx && !t->udp_own_addr_only) {
            int busy = peer_heavy_spray_active(c, ti);
            unsigned tx_width = busy ? UDP_PUNCH_ARRAY : UDP_DUAL_HARD_TX_ARRAY;
            open_udp_candidates_capped(c, t, tx_width, UDP_BIRTHDAY_CLIENT_ARRAY);
        }
        if (first && t->udp_punch_role == UDP_PUNCH_SEND && t->udp_dual_punch &&
            t->udp_peer_cone && !t->sym_count && !t->udp_own_addr_only && !t->lan &&
            !peer_is_local(&peer)) {
            open_udp_candidates_capped(c, t, 6u, UDP_PUNCH_CLIENT_ARRAY);
        }
        if (first && t->udp_punch_role == UDP_PUNCH_RECEIVE) {
            int busy = peer_heavy_spray_active(c, ti);
            if (split_eim_rx) {
                if (!t->udp_punch_kind || t->own_udp_split_eim) {
                    /* Cone or Split-EIM receiver needs 0 extra sockets: t->fd suffices. */
                } else if (t->udp_pool_blade_count > 0) {
                    unsigned width = (busy || t->udp_pool_degraded) ? (UDP_BLADE_SYM_ARRAY / 2u)
                                                                    : UDP_BLADE_SYM_ARRAY;
                    open_udp_candidates_capped(c, t, width, UDP_BLADE_CLIENT_ARRAY);
                } else if (own_compact_udp_pba) {
                    unsigned own_span = (unsigned)(t->udp_own_pba_hi - t->udp_own_pba_lo + 1u);
                    unsigned pba_cap = own_span / 8u;
                    if (pba_cap < 15u)
                        pba_cap = 15u;
                    if (pba_cap > 31u)
                        pba_cap = 31u;
                    open_udp_candidates_capped(c, t, busy ? UDP_PUNCH_ARRAY : pba_cap,
                                               UDP_BIRTHDAY_CLIENT_ARRAY);
                } else {
                    unsigned se_w = t->udp_punch_kind == 1 ? 8u : 32u;
                    open_udp_candidates_capped(c, t, busy ? UDP_PUNCH_ARRAY : se_w,
                                               UDP_BIRTHDAY_CLIENT_ARRAY);
                }
            } else if (blade_sym_rx) {
                unsigned width = (busy || t->udp_pool_degraded) ? (UDP_BLADE_SYM_ARRAY / 2u)
                                                                : UDP_BLADE_SYM_ARRAY;
                open_udp_candidates_capped(c, t, width, UDP_BLADE_CLIENT_ARRAY);
            } else if (t->udp_pool_blade_count > 0)
                open_udp_blade_candidates(c, t);
            else if (pba_multiseq_rx) {
                /* Compact PBA receiver keeps 0 candidate sockets: t->fd alone walks
                 * the peer's sequential queues so the subscriber PBA never overflows. */
            } else if (hashed_multiseq_rx && !hashed_rx_cross_lead) {
                open_udp_candidates_capped(c, t, busy ? UDP_PUNCH_ARRAY : UDP_HASHED_MULTISEQ_RX_ARRAY,
                                           UDP_BIRTHDAY_CLIENT_ARRAY);
            } else if (birthday_sym_rx) {
                int pba_mode = udp_pba_is_compact(t->udp_own_pba_lo, t->udp_own_pba_hi) ||
                               !c->tcp_nat.family[OP_FAM_V4].collected;
                unsigned sym_width = busy ? UDP_PUNCH_ARRAY
                                   : pba_mode ? UDP_BIRTHDAY_SYM_PBA_ARRAY
                                              : UDP_BIRTHDAY_SYM_ARRAY;
                open_udp_candidates_capped(c, t, sym_width, UDP_BIRTHDAY_CLIENT_ARRAY);
            } else if (birthday_rx && t->own_sym_dual_seq && t->udp_peer_cone && !t->sym_count) {
                open_udp_candidates_capped(c, t, busy ? UDP_PUNCH_ARRAY : UDP_CONE_MULTISEQ_ARRAY,
                                           UDP_BIRTHDAY_CLIENT_ARRAY);
            } else if (birthday_rx) {
                if (own_compact_udp_pba) {
                    unsigned own_span = (unsigned)(t->udp_own_pba_hi - t->udp_own_pba_lo + 1u);
                    unsigned pba_cap = own_span / 8u;
                    if (pba_cap < 15u)
                        pba_cap = 15u;
                    if (pba_cap > 31u)
                        pba_cap = 31u;
                    open_udp_candidates_capped(c, t, busy ? UDP_PUNCH_ARRAY : pba_cap,
                                               UDP_BIRTHDAY_CLIENT_ARRAY);
                } else if (busy)
                    open_udp_candidates(c, t);
                else
                    open_udp_birthday_candidates(c, t);
            } else if (t->udp_punch_kind == 2)
                open_udp_candidates(c, t);
        }
        if (burst) {
            unsigned pass = (unsigned)t->sym_sprayed++;
            t->sym_spray_at = now + (birthday_dual_rx ? UDP_BIRTHDAY_SPRAY_GAP : SYM_SPRAY_GAP);
            uint16_t target_span = birthday_sym_rx ? udp_birthday_sym_span(t->sym_count) : t->sym_count;
            if (split_eim_rx) {
                t->sym_spray_at = now + 350 * MS;
                unsigned total_socks = t->udp_candidate_count + 1u;
                unsigned m = t->peer_udp_split_eim_count <= 4u ? t->peer_udp_split_eim_count : 4u;
                unsigned sent = 0;
                for (unsigned s = 0; s < total_socks; ++s) {
                    op_socket sfd = s == 0u ? t->fd : t->udp_candidates[s - 1u];
                    for (unsigned pi = 0; pi < m; ++pi) {
                        uint16_t dport = t->peer_udp_split_eim_ports[pi];
                        if (dport < 1024u)
                            continue;
                        op_addr cdst = peer;
                        op_addr_set_port(&cdst, dport);
                        if (!udp_packet(sfd, &cdst, 4, 0, message))
                            ++sent;
                    }
                }
                if (pass == 0u && t->udp_pool_blade_count == 0 && t->udp_punch_kind > 0 &&
                    !t->own_udp_split_eim)
                    c->udp_prev_self_pkts += t->udp_own_addr_only ? total_socks : sent;
                char bnote[192];
                snprintf(bnote, sizeof(bnote),
                         "UDP punch split-EIM rx pass %u/%u: %u packets (%u sockets x %u static ports)",
                         pass + 1u, sym_rounds, sent, total_socks, m);
                emit(c, FASTP2P_EVENT_TUNNEL, t->id, 0, bnote);
            } else if (birthday_sym_rx) {
                uint16_t offset = (uint16_t)(pass * UDP_BIRTHDAY_SYM_BAND);
                uint16_t span = sym_window_span(t->sym_base, t->sym_up, target_span);
                send_udp_punch_window_slice(t, t->fd, peer, message,
                                            target_span, offset, UDP_BIRTHDAY_SYM_BAND);
                for (unsigned i = 0; i < t->udp_candidate_count; ++i) {
                    uint16_t cport = udp_birthday_sym_cand_port(t, target_span, offset,
                                                                UDP_BIRTHDAY_SYM_BAND, i);
                    if (cport) {
                        op_addr cdst = peer;
                        op_addr_set_port(&cdst, cport);
                        udp_packet(t->udp_candidates[i], &cdst, 4, 0, message);
                    }
                }
                if (offset < span) {
                    unsigned end = (unsigned)offset + UDP_BIRTHDAY_SYM_BAND;
                    if (end > (unsigned)span)
                        end = (unsigned)span;
                    char bnote[160];
                    snprintf(bnote, sizeof(bnote),
                             "UDP punch birthday-sym band %u/%u: %u sockets staggered over %c%u..%c%u",
                             pass + 1, sym_rounds, t->udp_candidate_count + 1,
                             t->sym_up ? '+' : '-', (unsigned)offset + 1u,
                             t->sym_up ? '+' : '-', end);
                    emit(c, FASTP2P_EVENT_TUNNEL, t->id, 0, bnote);
                }
            } else if (hashed_multiseq_rx) {
                int dir = t->sym_up ? 1 : -1;
                double launch_s = (t->peer_udp_learned_at && t->punch_started > t->peer_udp_learned_at)
                                      ? (double)(t->punch_started - t->peer_udp_learned_at) / (double)NS
                                      : 0.0;
                if (launch_s > 4.0)
                    launch_s = 4.0;
                uint16_t qs[DQ_QUEUE_MAX];
                unsigned qn = 0;
                for (unsigned i = 0; i < t->peer_udp_seq_q_count && qn < DQ_QUEUE_MAX; ++i)
                    if (t->peer_udp_seq_q[i] >= 1024u)
                        qs[qn++] = t->peer_udp_seq_q[i];
                if (!qn)
                    qs[qn++] = t->sym_base;
                int has_lo = 0, has_hi = 0;
                for (unsigned i = 0; i < qn; ++i) {
                    if (qs[i] < 32768u)
                        has_lo = 1;
                    else
                        has_hi = 1;
                }
                int half_wrap = has_hi ? ((has_lo && qn >= 3u) ? 2 : 0) : 1;
                int aff_half = (has_lo && has_hi)
                                   ? blade_affinity_port_half(c, t->peer_id, &t->peer_addr, now)
                                   : 0;
                if (pass < hashed_rx_cross_n) {
                    t->sym_spray_at = now + UDP_HASHED_CROSS_GAP;
                    double el_s = (t->punch_started && now > t->punch_started)
                                      ? (double)(now - t->punch_started) / (double)NS
                                      : 0.0;
                    int32_t rshift = (int32_t)((double)t->peer_udp_rate * (launch_s + el_s + 0.10) + 0.5);
                    int32_t peer_cross_shift = (int32_t)(pass * 128u);
                    unsigned per_q = 256u / qn;
                    unsigned par = pass & 1u;
                    unsigned sent = 0;
                    for (unsigned s = 0; s < per_q; ++s) {
                        /* Walk peer queues DOWNWARD while own PBA tip advances UPWARD so
                         * the two 5-tuple trajectories cross with opposite slopes. */
                        int32_t desc_step = (int32_t)((per_q - 1u - s) * 2u + par) - 8;
                        for (unsigned qi = 0; qi < qn; ++qi) {
                            if ((aff_half == 1 && qs[qi] >= 32768u && (s & 3u) != 0u) ||
                                (aff_half == 2 && qs[qi] < 32768u && (s & 3u) != 0u)) {
                                /* Redirect 75% of off-card slots to extend dense +1 coverage on the active card! */
                                unsigned fav_qi = 0;
                                for (unsigned f = 0; f < qn; ++f)
                                    if ((aff_half == 1 && qs[f] < 32768u) ||
                                        (aff_half == 2 && qs[f] >= 32768u)) {
                                        if (((s + qi) & 1u) == 0u || fav_qi == 0u)
                                            fav_qi = f;
                                    }
                                int32_t alt_step = (int32_t)((per_q - 1u - s) * 2u + (par ^ 1u)) - 8;
                                uint16_t fport = tcp_dq_project_port(qs[fav_qi],
                                                                     dir * (rshift + peer_cross_shift + alt_step),
                                                                     half_wrap);
                                op_addr fdst = peer;
                                op_addr_set_port(&fdst, fport);
                                if (!udp_packet(t->fd, &fdst, 4, 0, message))
                                    ++sent;
                                continue;
                            }
                            uint16_t bport = tcp_dq_project_port(qs[qi],
                                                                 dir * (rshift + peer_cross_shift + desc_step),
                                                                 half_wrap);
                            op_addr dst = peer;
                            op_addr_set_port(&dst, bport);
                            if (!udp_packet(t->fd, &dst, 4, 0, message))
                                ++sent;
                        }
                    }
                    if (t->udp_pool_blade_count == 0)
                        c->udp_prev_self_pkts += sent;
                    char bnote[208];
                    snprintf(bnote, sizeof(bnote),
                             "UDP punch hashed-PBA cross-sweep pass %u/%u: %u packets across %u queues (shift %d)",
                             pass + 1u, hashed_rx_cross_n, sent, qn, (int)(rshift + peer_cross_shift));
                    emit(c, FASTP2P_EVENT_TUNNEL, t->id, 0, bnote);
                } else {
                    unsigned wall_pass = pass - hashed_rx_cross_n;
                    if (!t->udp_candidate_count) {
                        int busy = peer_heavy_spray_active(c, ti);
                        open_udp_candidates_capped(c, t, busy ? UDP_PUNCH_ARRAY : UDP_HASHED_MULTISEQ_RX_ARRAY,
                                                   UDP_BIRTHDAY_CLIENT_ARRAY);
                    }
                    t->sym_spray_at = now + (t->peer_udp_addr_only && wall_pass == 2u
                                                 ? (2000 * MS)
                                                 : UDP_BIRTHDAY_SPRAY_GAP);
                    int32_t rshift = (int32_t)((double)t->peer_udp_rate * (launch_s + 0.15) + 0.5);
                    int32_t apdm_shift = 0;
                    if (!t->peer_udp_addr_only) {
                        double comb_start_s = (double)(hashed_rx_cross_n * UDP_HASHED_CROSS_GAP) / (double)NS;
                        double total_el_s = (t->punch_started && now > t->punch_started)
                                                ? (double)(now - t->punch_started) / (double)NS
                                                : 0.0;
                        double comb_el_s = total_el_s > comb_start_s ? (total_el_s - comb_start_s) : 0.0;
                        rshift = (int32_t)((double)t->peer_udp_rate * (launch_s + total_el_s + 0.10) + 0.5);
                        /* Peer sends 128 dyadic-comb packets every 100 ms across 2 card queues = 640 ports/s! */
                        apdm_shift = (int32_t)(hashed_rx_cross_n * 128u) +
                                     (int32_t)(comb_el_s * 640.0 + 0.5);
                    }
                    unsigned per_q = qn <= 2u ? 24u : 20u;
                    unsigned total_socks = t->udp_candidate_count + 1u;
                    unsigned sent = 0;
                    for (unsigned s = 0; s < per_q; ++s) {
                        int32_t off;
                        if (t->peer_udp_addr_only) {
                            if (wall_pass == 0u)
                                off = -8 + (int32_t)s;
                            else if (wall_pass == 1u)
                                off = -8 + (int32_t)per_q + (int32_t)s;
                            else if (wall_pass == 2u)
                                off = (s < per_q / 2u) ? (-8 - 1 - (int32_t)s)
                                                       : (-8 + (int32_t)(2u * per_q) + (int32_t)(s - per_q / 2u));
                            else
                                off = -6 + (int32_t)s;
                        } else {
                            /* Sliding lockstep window centered ahead of the peer's live comb front. */
                            off = -12 + (int32_t)(s * 4u + (wall_pass & 3u));
                        }
                        for (unsigned qi = 0; qi < qn; ++qi) {
                            uint16_t bport = tcp_dq_project_port(qs[qi],
                                                                 dir * (rshift + apdm_shift + off),
                                                                 half_wrap);
                            op_addr dst = peer;
                            op_addr_set_port(&dst, bport);
                            for (unsigned c_idx = 0; c_idx < total_socks; ++c_idx) {
                                op_socket sfd = c_idx == 0u ? t->fd : t->udp_candidates[c_idx - 1u];
                                if (!udp_packet(sfd, &dst, 4, 0, message))
                                    ++sent;
                            }
                        }
                    }
                    if (t->udp_pool_blade_count == 0)
                        c->udp_prev_self_pkts += sent;
                    char bnote[224];
                    snprintf(bnote, sizeof(bnote),
                             "UDP punch hashed-PBA rx wall pass %u/%u: %u sockets x %u/%u queue targets (rate %u/s, shift %d)",
                             wall_pass + 1u, sym_rounds - hashed_rx_cross_n, total_socks, per_q, qn,
                             t->peer_udp_rate, (int)(rshift + apdm_shift));
                    emit(c, FASTP2P_EVENT_TUNNEL, t->id, 0, bnote);
                }
            } else if (pba_multiseq_rx) {
                unsigned rot = pass / UDP_PBA_MULTISEQ_SUBPASSES;
                unsigned sub = pass % UDP_PBA_MULTISEQ_SUBPASSES;
                t->sym_spray_at = now + UDP_PBA_MULTISEQ_SUB_GAP;
                int dir = t->sym_up ? 1 : -1;
                double launch_s = (t->peer_udp_learned_at && t->punch_started > t->peer_udp_learned_at)
                                      ? (double)(t->punch_started - t->peer_udp_learned_at) / (double)NS
                                      : 0.0;
                if (launch_s > 4.0)
                    launch_s = 4.0;
                double rot_el_s = (double)rot *
                                  ((double)(UDP_PBA_MULTISEQ_SUBPASSES * UDP_PBA_MULTISEQ_SUB_GAP) / (double)NS);
                int32_t rshift = (int32_t)((double)t->peer_udp_rate * (launch_s + rot_el_s + 0.10) + 0.5);
                uint16_t qs[4];
                uint16_t q_alt = t->sym_seq_alt ? t->sym_seq_alt : t->sym_alt_base;
                unsigned qn = udp_collect_sorted_seq_queues(t->peer_udp_seq_q, t->peer_udp_seq_q_count,
                                                            t->sym_base, q_alt, qs);
                if (!qn)
                    qs[qn++] = t->sym_base;
                int has_lo = 0, has_hi = 0;
                for (unsigned i = 0; i < qn; ++i) {
                    if (qs[i] < 32768u)
                        has_lo = 1;
                    else
                        has_hi = 1;
                }
                int half_wrap = has_hi ? ((has_lo && qn >= 3u) ? 2 : 0) : 1;
                unsigned own_span = (unsigned)(t->udp_own_pba_hi - t->udp_own_pba_lo + 1u);
                unsigned slots_per_q = 0, band_stride = 0, steps_per_q = 0;
                udp_pba_multiseq_plan(qn, own_span, t->peer_udp_addr_only,
                                      &slots_per_q, &band_stride, &steps_per_q);
                int32_t rot_shift = (int32_t)(rot * steps_per_q);
                int32_t center_lead = t->peer_udp_addr_only ? 24 : 34;
                unsigned sent = 0;
                for (unsigned qi = 0; qi < qn; ++qi) {
                    for (unsigned s = 0; s < slots_per_q; ++s) {
                        int32_t off = rshift + rot_shift + (int32_t)(qi * band_stride) +
                                      center_lead + (int32_t)s;
                        uint16_t bport = tcp_dq_project_port(qs[qi], dir * off, half_wrap);
                        op_addr dst = peer;
                        op_addr_set_port(&dst, bport);
                        if (!udp_packet(t->fd, &dst, 4, 0, message))
                            ++sent;
                    }
                }
                if (sub == 0u) {
                    if (t->udp_pool_blade_count == 0)
                        c->udp_prev_self_pkts += sent;
                    char bnote[224];
                    snprintf(bnote, sizeof(bnote),
                             "UDP punch PBA-multiseq rx rotation %u/%u: %u PBA ports across %u queues (span %u..%u, shift %d)",
                             rot + 1u, UDP_PBA_MULTISEQ_RX_ROTS, sent, qn,
                             (unsigned)t->udp_own_pba_lo, (unsigned)t->udp_own_pba_hi,
                             (int)(rshift + rot_shift));
                    emit(c, FASTP2P_EVENT_TUNNEL, t->id, 0, bnote);
                }
            } else if (birthday_dual_rx) {
                if (pass == 0) {
                    uint16_t c_main = own_compact_udp_pba ? 8u : 64u;
                    uint16_t c_alt = own_compact_udp_pba ? 4u : 32u;
                    if (t->sym_base)
                        send_udp_centered(t->fd, peer, message, t->sym_base, c_main, 0);
                    if (t->sym_alt_base)
                        send_udp_centered(t->fd, peer, message, t->sym_alt_base, c_alt, 0);
                }
                unsigned total_socks = t->udp_candidate_count + 1u;
                unsigned base_idx = pass * total_socks;
                unsigned sent = 0;
                for (unsigned s = 0; s < total_socks; ++s) {
                    op_socket sfd = s == 0u ? t->fd : t->udp_candidates[s - 1u];
                    uint16_t dport = udp_birthday_port(t, base_idx + s);
                    op_addr cdst = peer;
                    op_addr_set_port(&cdst, dport);
                    if (!udp_packet(sfd, &cdst, 4, 0, message))
                        ++sent;
                }
                if (t->udp_pool_blade_count == 0)
                    c->udp_prev_self_pkts += sent;
                char bnote[176];
                snprintf(bnote, sizeof(bnote),
                         "UDP punch dual-hard rx pass %u/%u: %u random ports across %u sockets",
                         pass + 1u, sym_rounds, sent, total_socks);
                emit(c, FASTP2P_EVENT_TUNNEL, t->id, 0, bnote);
            } else if (blade_sym_rx) {
                t->sym_spray_at = now + UDP_BLADE_SYM_SPRAY_GAP;
                double elapsed_s = (t->peer_udp_learned_at && now > t->peer_udp_learned_at)
                                       ? (double)(now - t->peer_udp_learned_at) / (double)NS
                                       : 0.0;
                unsigned total_socks = t->udp_candidate_count + 1u;
                unsigned rx_span = t->udp_pool_degraded ? UDP_BLADE_SYM_DEGRADED_SPAN
                                                        : UDP_BLADE_SYM_RX_SPAN;
                unsigned sent = 0;
                for (unsigned d = 0; d < rx_span; ++d) {
                    uint16_t dport = udp_blade_sym_rx_port(t, pass, elapsed_s, d, rx_span);
                    if (!dport)
                        continue;
                    op_socket sfd = (d % total_socks) == 0u
                                        ? t->fd
                                        : t->udp_candidates[(d % total_socks) - 1u];
                    op_addr cdst = peer;
                    op_addr_set_port(&cdst, dport);
                    if (!udp_packet(sfd, &cdst, 4, 0, message))
                        ++sent;
                }
                char bnote[192];
                snprintf(bnote, sizeof(bnote),
                         "UDP punch blade-sym rx pass %u/%u: %u packets across %u sockets (elapsed %.2fs, rate %u/s)%s",
                         pass + 1, sym_rounds, sent, total_socks, elapsed_s, t->peer_udp_rate,
                         t->udp_pool_degraded ? " [degraded]" : "");
                emit(c, FASTP2P_EVENT_TUNNEL, t->id, 0, bnote);
            } else if (t->udp_punch_role == UDP_PUNCH_RECEIVE && !t->udp_punch_kind &&
                       t->sym_dual_seq && t->peer_udp_seq_q_count > 0u) {
                int dir = t->sym_up ? 1 : -1;
                double elapsed_s = (t->peer_udp_learned_at && now > t->peer_udp_learned_at)
                                       ? (double)(now - t->peer_udp_learned_at) / (double)NS
                                       : 0.0;
                if (elapsed_s > 6.0)
                    elapsed_s = 6.0;
                int32_t rshift = (int32_t)((double)t->peer_udp_rate * elapsed_s + 0.5);
                unsigned qn = t->peer_udp_seq_q_count;
                int has_lo = 0, has_hi = 0;
                for (unsigned qi = 0; qi < qn; ++qi) {
                    if (t->peer_udp_seq_q[qi] < 32768u)
                        has_lo = 1;
                    else
                        has_hi = 1;
                }
                int half_wrap = has_hi ? ((has_lo && qn >= 3u) ? 2 : 0) : 1;
                unsigned per_q = qn <= 2u ? 64u : 40u;
                for (unsigned s = 0; s < per_q; ++s) {
                    int32_t off = -8 + (int32_t)s;
                    for (unsigned qi = 0; qi < qn; ++qi) {
                        op_addr dst = peer;
                        op_addr_set_port(&dst, tcp_dq_project_port(t->peer_udp_seq_q[qi],
                                                                   dir * (rshift + off), half_wrap));
                        udp_packet(t->fd, &dst, 4, 0, message);
                    }
                }
            } else {
                send_udp_punch_window_pass(t, t->fd, peer, message, target_span, pass, now);
                uint16_t count = t->sym_count < UDP_PUNCH_EXTRA_WINDOW ? t->sym_count : UDP_PUNCH_EXTRA_WINDOW;
                for (unsigned i = 0; i < t->udp_candidate_count; ++i) {
                    send_udp_punch_window_pass(t, t->udp_candidates[i], peer, message, count, pass, now);
                    udp_packet(t->udp_candidates[i], &peer, 4, 0, message);
                }
            }
            send_udp_candidate_blades(t, &peer, message, now, first);
        } else {
            if (cone_dyadic_burst) {
                unsigned pass = (unsigned)t->sym_sprayed++;
                t->sym_spray_at = now + UDP_DYADIC_COMB_GAP;
                unsigned sent = 0;
                if (pass == 0u && t->peer_udp_hashed_pool_count > 0u) {
                    unsigned hp_n = t->peer_udp_hashed_pool_count;
                    if (hp_n > TCP_POOL_ADDR_MAX)
                        hp_n = TCP_POOL_ADDR_MAX;
                    for (unsigned hi = 0; hi < hp_n; ++hi) {
                        uint16_t hp_base = t->peer_udp_hashed_pools[hi];
                        if (hp_base < 1024u)
                            continue;
                        unsigned h_step = (t->punch_round < 3u && t->peer_udp_mod_step >= 2u &&
                                           (hp_base % t->peer_udp_mod_step) == t->peer_udp_mod_rem)
                                              ? (unsigned)t->peer_udp_mod_step
                                              : 1u;
                        for (unsigned s = 1u; s <= 24u; ++s) {
                            op_addr hdst = peer;
                            op_addr_set_port(&hdst, tcp_port_wrap_add(hp_base, (int32_t)(s * h_step)));
                            if (!udp_packet(t->fd, &hdst, 4, 0, message))
                                ++sent;
                        }
                    }
                }
                unsigned base_idx = pass * UDP_DYADIC_COMB_SLOTS;
                unsigned slots = UDP_DYADIC_COMB_SLOTS;
                if (base_idx >= cone_dyadic_total)
                    slots = 0u;
                else if (base_idx + slots > cone_dyadic_total)
                    slots = cone_dyadic_total - base_idx;
                for (unsigned s = 0; s < slots; ++s) {
                    uint16_t port = udp_dyadic_comb_port(t, base_idx + s);
                    op_addr dst = peer;
                    op_addr_set_port(&dst, port);
                    if (!udp_packet(t->fd, &dst, 4, 0, message))
                        ++sent;
                }
                if (sent && (pass == 0u || pass == 7u || pass == 15u || pass + 1u == cone_dyadic_passes)) {
                    unsigned stride = pass < 8u ? 128u : (pass < 16u ? 64u : 32u);
                    char who[OP_ADDR_TEXT], bnote[208];
                    op_addr_text(&peer, who, sizeof(who));
                    snprintf(bnote, sizeof(bnote),
                             "UDP punch dyadic stride comb: %u ports (stride %u, pass %u/%u) to %s",
                             sent, stride, pass + 1u, cone_dyadic_passes, who);
                    emit(c, FASTP2P_EVENT_TUNNEL, t->id, 0, bnote);
                }
            } else if (split_eim_multiseq_burst) {
                unsigned pass = (unsigned)t->sym_sprayed++;
                t->sym_spray_at = now + 250 * MS;
                int dir = t->sym_up ? 1 : -1;
                double launch_s = (t->peer_udp_learned_at && t->punch_started > t->peer_udp_learned_at)
                                      ? (double)(t->punch_started - t->peer_udp_learned_at) / (double)NS
                                      : 0.0;
                if (launch_s > 6.0)
                    launch_s = 6.0;
                int32_t rshift = (int32_t)((double)t->peer_udp_rate * (launch_s + 0.05) + 0.5);
                uint16_t qs[4];
                uint16_t q_alt = t->sym_seq_alt ? t->sym_seq_alt : t->sym_alt_base;
                unsigned qn = udp_collect_sorted_seq_queues(t->peer_udp_seq_q, t->peer_udp_seq_q_count,
                                                            t->sym_base, q_alt, qs);
                if (!qn)
                    qs[qn++] = t->sym_base;
                int has_lo = 0, has_hi = 0;
                for (unsigned i = 0; i < qn; ++i) {
                    if (qs[i] < 32768u)
                        has_lo = 1;
                    else
                        has_hi = 1;
                }
                int half_wrap = has_hi ? ((has_lo && qn >= 3u) ? 2 : 0) : 1;
                unsigned per_q = 384u / qn;
                int32_t band_base;
                switch (pass) {
                case 0u: band_base = -24; break;
                case 1u: band_base = -24 + (int32_t)per_q; break;
                case 2u: band_base = -24 - (int32_t)per_q; break;
                case 3u: band_base = -24 + (int32_t)(2u * per_q); break;
                case 4u: band_base = -24 - (int32_t)(2u * per_q); break;
                case 5u: band_base = -24 + (int32_t)(3u * per_q); break;
                case 6u: band_base = -24; break;
                default: band_base = -24 + (int32_t)per_q; break;
                }
                unsigned sent = 0;
                for (unsigned s = 0; s < per_q; ++s) {
                    for (unsigned qi = 0; qi < qn; ++qi) {
                        op_addr dst = peer;
                        op_addr_set_port(&dst, tcp_dq_project_port(qs[qi],
                                                                   dir * (rshift + band_base + (int32_t)s),
                                                                   half_wrap));
                        if (!udp_packet(t->fd, &dst, 4, 0, message))
                            ++sent;
                    }
                }
                if (sent) {
                    char who[OP_ADDR_TEXT], bnote[216];
                    op_addr_text(&peer, who, sizeof(who));
                    snprintf(bnote, sizeof(bnote),
                             "UDP punch split-EIM multi-seq sweep: %u ports across %u queues to %s (shift %d, pass %u/8)",
                             sent, qn, who, (int)(rshift + band_base), pass + 1u);
                    emit(c, FASTP2P_EVENT_TUNNEL, t->id, 0, bnote);
                }
            } else if (split_eim_pair_burst) {
                unsigned pass = (unsigned)t->sym_sprayed++;
                t->sym_spray_at = now + 200 * MS;
                unsigned total_socks = t->udp_candidate_count + 1u;
                unsigned m = t->peer_udp_split_eim_count <= 4u ? t->peer_udp_split_eim_count : 4u;
                unsigned sent = 0;
                for (unsigned s = 0; s < total_socks; ++s) {
                    op_socket sfd = s == 0u ? t->fd : t->udp_candidates[s - 1u];
                    for (unsigned pi = 0; pi < m; ++pi) {
                        uint16_t dport = t->peer_udp_split_eim_ports[pi];
                        if (dport < 1024u)
                            continue;
                        op_addr dst = peer;
                        op_addr_set_port(&dst, dport);
                        if (!udp_packet(sfd, &dst, 4, 0, message))
                            ++sent;
                    }
                }
                if (sent && pass == 0u) {
                    char who[OP_ADDR_TEXT], bnote[192];
                    op_addr_text(&peer, who, sizeof(who));
                    snprintf(bnote, sizeof(bnote),
                             "UDP punch split-EIM pair: %u packets (%u sockets x %u static ports) to %s",
                             sent, total_socks, m, who);
                    emit(c, FASTP2P_EVENT_TUNNEL, t->id, 0, bnote);
                }
            } else if (multiseq_hashed_burst) {
                unsigned pass = (unsigned)t->sym_sprayed++;
                if (pass < hashed_tx_cross_n) {
                    t->sym_spray_at = now + UDP_HASHED_CROSS_GAP;
                    unsigned hp_n = t->peer_udp_hashed_pool_count;
                    if (hp_n > TCP_POOL_ADDR_MAX)
                        hp_n = TCP_POOL_ADDR_MAX;
                    unsigned per_hp = 256u / (hp_n ? hp_n : 1u);
                    unsigned base_off = pass * per_hp;
                    unsigned sent = 0;
                    for (unsigned s = 0; s < per_hp; ++s) {
                        for (unsigned hi = 0; hi < hp_n; ++hi) {
                            uint16_t hp_base = t->peer_udp_hashed_pools[hi];
                            unsigned h_step = (t->punch_round < 3u && t->peer_udp_mod_step >= 2u &&
                                               (hp_base % t->peer_udp_mod_step) == t->peer_udp_mod_rem)
                                                  ? (unsigned)t->peer_udp_mod_step
                                                  : 1u;
                            uint16_t hport = tcp_port_wrap_add(hp_base,
                                                               (int32_t)((1u + base_off + s) * h_step));
                            op_addr dst = peer;
                            op_addr_set_port(&dst, hport);
                            if (!udp_packet(t->fd, &dst, 4, 0, message))
                                ++sent;
                        }
                    }
                    if (t->udp_pool_blade_count == 0)
                        c->udp_prev_self_pkts += sent;
                    char who[OP_ADDR_TEXT], bnote[224];
                    op_addr_text(&peer, who, sizeof(who));
                    snprintf(bnote, sizeof(bnote),
                             "UDP punch multi-seq cross-sweep: %u packets across %u peer PBA pools (pass %u/%u) to %s",
                             sent, hp_n, pass + 1u, hashed_tx_cross_n, who);
                    emit(c, FASTP2P_EVENT_TUNNEL, t->id, 0, bnote);
                } else {
                    unsigned comb_pass = pass - hashed_tx_cross_n;
                    t->sym_spray_at = now + UDP_HASHED_MULTISEQ_TX_GAP;
                    unsigned base_idx = comb_pass * UDP_DYADIC_COMB_SLOTS;
                    unsigned slots = UDP_DYADIC_COMB_SLOTS;
                    if (base_idx >= UDP_HASHED_MULTISEQ_TX_TOTAL)
                        slots = 0u;
                    else if (base_idx + slots > UDP_HASHED_MULTISEQ_TX_TOTAL)
                        slots = UDP_HASHED_MULTISEQ_TX_TOTAL - base_idx;
                    unsigned sent = 0;
                    for (unsigned s = 0; s < slots; ++s) {
                        uint16_t port = udp_dyadic_comb_port(t, base_idx + s);
                        op_addr dst = peer;
                        op_addr_set_port(&dst, port);
                        if (!udp_packet(t->fd, &dst, 4, 0, message))
                            ++sent;
                        unsigned pair_step = (t->punch_round < 3u && t->peer_udp_mod_step >= 2u &&
                                              (t->peer_udp_mod_step & 1u) == 0u)
                                                 ? (unsigned)t->peer_udp_mod_step
                                                 : 1u;
                        uint16_t p_odd = tcp_port_wrap_add(port, (int32_t)pair_step);
                        op_addr_set_port(&dst, p_odd);
                        if (!udp_packet(t->fd, &dst, 4, 0, message))
                            ++sent;
                    }
                    if (t->udp_pool_blade_count == 0)
                        c->udp_prev_self_pkts += sent;
                    if (sent && (comb_pass == 0u || comb_pass == 7u || comb_pass == 15u ||
                                 comb_pass == 31u || comb_pass == 63u)) {
                        unsigned stride = comb_pass < 8u ? 128u : (comb_pass < 16u ? 64u : (comb_pass < 32u ? 32u : 16u));
                        char who[OP_ADDR_TEXT], bnote[224];
                        op_addr_text(&peer, who, sizeof(who));
                        snprintf(bnote, sizeof(bnote),
                                 "UDP punch pinned-queue dyadic pair comb: %u packets (stride %u, pass %u/%u) to %s",
                                 sent, stride, comb_pass + 1u, UDP_HASHED_MULTISEQ_TX_PASSES, who);
                        emit(c, FASTP2P_EVENT_TUNNEL, t->id, 0, bnote);
                    }
                }
            } else if (cone_multiseq_burst) {
                unsigned pass = (unsigned)t->sym_sprayed++;
                t->sym_spray_at = now + 250 * MS;
                int dir = t->sym_up ? 1 : -1;
                double elapsed_s = (t->peer_udp_learned_at && now > t->peer_udp_learned_at)
                                       ? (double)(now - t->peer_udp_learned_at) / (double)NS
                                       : 0.0;
                if (elapsed_s > 6.0)
                    elapsed_s = 6.0;
                int32_t rshift = (int32_t)((double)t->peer_udp_rate * elapsed_s + 0.5);
                uint16_t qs[DQ_QUEUE_MAX];
                unsigned qn = 0;
                for (unsigned i = 0; i < t->peer_udp_seq_q_count && qn < DQ_QUEUE_MAX; ++i)
                    if (t->peer_udp_seq_q[i] >= 1024u)
                        qs[qn++] = t->peer_udp_seq_q[i];
                if (!qn)
                    qs[qn++] = t->sym_base;
                int has_lo = 0, has_hi = 0;
                for (unsigned i = 0; i < qn; ++i) {
                    if (qs[i] < 32768u)
                        has_lo = 1;
                    else
                        has_hi = 1;
                }
                int half_wrap = has_hi ? ((has_lo && qn >= 3u) ? 2 : 0) : 1;
                unsigned per_q = qn <= 2u ? 48u : 32u;
                int32_t band_base = (pass == 3u) ? -8 : (-8 + (int32_t)(pass * per_q));
                unsigned sent = 0;
                for (unsigned s = 0; s < per_q; ++s) {
                    for (unsigned qi = 0; qi < qn; ++qi) {
                        op_addr dst = peer;
                        op_addr_set_port(&dst, tcp_dq_project_port(qs[qi],
                                                                   dir * (rshift + band_base + (int32_t)s),
                                                                   half_wrap));
                        if (!udp_packet(t->fd, &dst, 4, 0, message))
                            ++sent;
                    }
                }
                if (sent) {
                    char who[OP_ADDR_TEXT], bnote[200];
                    op_addr_text(&peer, who, sizeof(who));
                    snprintf(bnote, sizeof(bnote),
                             "UDP punch cone multi-seq sweep: %u ports across %u queues to %s (pass %u/%u)",
                             sent, qn, who, pass + 1u, UDP_CONE_MULTISEQ_PASSES);
                    emit(c, FASTP2P_EVENT_TUNNEL, t->id, 0, bnote);
                }
            } else if (blade_burst) {
                unsigned step = (unsigned)t->sym_sprayed++;
                unsigned pass = step / blade_subs;
                unsigned sub = step % blade_subs;
                t->sym_spray_at = now + ((blade_sym_tx ? UDP_BLADE_SYM_SPRAY_GAP : UDP_BLADE_SPRAY_GAP) / blade_subs);
                double elapsed_s = (t->peer_udp_blades_at && now > t->peer_udp_blades_at)
                                       ? (double)(now - t->peer_udp_blades_at) / (double)NS
                                       : 0.0;
                unsigned slots_per_blade = blade_sym_tx ? UDP_BLADE_SYM_SLOTS_PER_BLADE
                                                        : UDP_BLADE_SLOTS_PER_BLADE;
                int aff = blade_affinity_index(c, t->peer_id, t->peer_udp_blades,
                                               t->peer_udp_blade_count, now);
                unsigned aff_slots = 0, other_slots = slots_per_blade;
                if (aff >= 0 && t->peer_udp_blade_count >= 2u) {
                    blade_affinity_split(slots_per_blade * t->peer_udp_blade_count,
                                         t->peer_udp_blade_count, &aff_slots, &other_slots);
                }
                unsigned sent = 0;
                /* Multi-Blade Main-Port Mirroring: on port-preserving multi-WAN routers,
                 * traffic towards us may egress a secondary blade IP with the exact same
                 * primary port (or blade anchor port). Mirror [P_main - 1 .. P_main + 4]
                 * and [P_blade - 1 .. P_blade + 4] across every peer blade IP first. */
                if (sub == 0u && pass < 4u) {
                    uint16_t main_p = op_addr_port(&peer);
                    for (unsigned b = 0; b < t->peer_udp_blade_count; ++b) {
                        uint16_t anchors[2] = {main_p, t->peer_udp_blades[b].port};
                        for (unsigned ai = 0; ai < 2u; ++ai) {
                            uint16_t ap = anchors[ai];
                            if (ap < 1024u || (ai == 1u && ap == main_p))
                                continue;
                            for (int delta = -1; delta <= 4; ++delta) {
                                op_addr mdst = t->peer_udp_blades[b].addr;
                                op_addr_set_port(&mdst, tcp_port_wrap_add(ap, delta));
                                if (!udp_packet(t->fd, &mdst, 4, 0, message))
                                    ++sent;
                            }
                        }
                    }
                }
                if (blade_sym_tx) {
                    unsigned max_s = aff_slots > other_slots ? aff_slots : other_slots;
                    for (unsigned s = sub; s < max_s; s += blade_subs) {
                        for (unsigned b = 0; b < t->peer_udp_blade_count; ++b) {
                            unsigned b_cap = (aff >= 0 && b == (unsigned)aff) ? aff_slots : other_slots;
                            uint32_t b_stride = (aff >= 0 && b == (unsigned)aff)
                                                    ? UDP_BLADE_AFFINITY_STRIDE
                                                    : UDP_BLADE_STRIDE;
                            if (s >= b_cap)
                                continue;
                            uint16_t port = udp_blade_comb_port_strided(&t->peer_udp_blades[b],
                                                                        elapsed_s, pass, s, b_stride);
                            op_addr dst = t->peer_udp_blades[b].addr;
                            op_addr_set_port(&dst, port);
                            if (!udp_packet(t->fd, &dst, 4, 0, message))
                                ++sent;
                        }
                    }
                } else {
                    for (unsigned b = 0; b < t->peer_udp_blade_count; ++b) {
                        unsigned b_cap = (aff >= 0 && b == (unsigned)aff) ? aff_slots : other_slots;
                        uint32_t b_stride = (aff >= 0 && b == (unsigned)aff)
                                                ? UDP_BLADE_AFFINITY_STRIDE
                                                : UDP_BLADE_STRIDE;
                        for (unsigned s = sub; s < b_cap; s += blade_subs) {
                            uint16_t port = udp_blade_comb_port_strided(&t->peer_udp_blades[b],
                                                                        elapsed_s, pass, s, b_stride);
                            op_addr dst = t->peer_udp_blades[b].addr;
                            op_addr_set_port(&dst, port);
                            if (!udp_packet(t->fd, &dst, 4, 0, message))
                                ++sent;
                        }
                    }
                }
                if (t->udp_pool_blade_count == 0)
                    c->udp_prev_self_pkts += sent;
                if (sent) {
                    char bnote[200];
                    snprintf(bnote, sizeof(bnote),
                             "UDP punch blade comb: %u packets across %u blades (%u/blade, stride %u%s, elapsed %.2fs, pass %u.%u)",
                             sent, t->peer_udp_blade_count,
                             (other_slots + blade_subs - 1u) / blade_subs,
                             aff >= 0 ? UDP_BLADE_AFFINITY_STRIDE : UDP_BLADE_STRIDE,
                             aff >= 0 ? " [affinity]" : "", elapsed_s, pass + 1, sub + 1);
                    emit(c, FASTP2P_EVENT_TUNNEL, t->id, 0, bnote);
                }
            } else if (multiseq_pba_burst) {
                unsigned pass = (unsigned)t->sym_sprayed++;
                unsigned rot = pass / UDP_PBA_MULTISEQ_SUBPASSES;
                unsigned sub = pass % UDP_PBA_MULTISEQ_SUBPASSES;
                t->sym_spray_at = now + UDP_PBA_MULTISEQ_SUB_GAP;
                uint16_t own_qs[4];
                unsigned own_qn = udp_collect_sorted_seq_queues(t->own_udp_seq_q, t->own_udp_seq_q_count,
                                                                t->mapped_port, t->own_sym_alt_base, own_qs);
                if (!own_qn && t->mapped_port >= 1024u)
                    own_qs[own_qn++] = t->mapped_port;
                unsigned peer_span = (unsigned)(t->peer_udp_pba_hi - t->peer_udp_pba_lo + 1u);
                unsigned slots_per_q = 0, band_stride = 0, steps_per_q = 0;
                udp_pba_multiseq_plan(own_qn, peer_span, t->udp_own_addr_only,
                                      &slots_per_q, &band_stride, &steps_per_q);
                unsigned eff_card_q = udp_seq_active_card_queues(own_qs, own_qn);
                unsigned mod_p = slots_per_q >= 9u ? 7u : (slots_per_q >= 7u ? 5u : 3u);
                unsigned coprime_mul = mod_p == 7u ? 5u : (mod_p == 5u ? 3u : 2u);
                unsigned lead = slots_per_q >= 9u ? 2u : 1u;
                unsigned g_chunk = mod_p < 5u ? mod_p : 5u;
                unsigned socks_per_q = (steps_per_q + g_chunk - 1u) / g_chunk;
                unsigned tx_pkts = t->udp_own_addr_only ? (64u * eff_card_q) : (steps_per_q * eff_card_q);
                unsigned want_socks = t->udp_own_addr_only ? tx_pkts : (socks_per_q * eff_card_q);
                if (want_socks < 1u)
                    want_socks = 1u;
                if (sub == 0u) {
                    if (rot > 0u)
                        close_udp_candidates(t);
                    if (want_socks > 1u) {
                        int busy = peer_heavy_spray_active(c, ti);
                        unsigned cap_w = busy ? (want_socks / 2u) : (want_socks - 1u);
                        open_udp_candidates_capped(c, t, cap_w, UDP_BIRTHDAY_CLIENT_ARRAY);
                    }
                }
                unsigned total_socks = t->udp_candidate_count + 1u;
                uint16_t tip1 = t->peer_udp_pba_tip1;
                uint16_t tip2 = t->peer_udp_pba_tip2;
                if (!tip1 && t->sym_base >= t->peer_udp_pba_lo && t->sym_base <= t->peer_udp_pba_hi)
                    tip1 = t->sym_base;
                int dual_tip = (tip1 != 0 && tip2 != 0 && tip2 != tip1);
                unsigned sent = 0;
                for (unsigned k = 0; k < tx_pkts; ++k) {
                    unsigned q_lane = k % eff_card_q;
                    unsigned q_step = k / eff_card_q;
                    unsigned s_idx = t->udp_own_addr_only
                                         ? (k % total_socks)
                                         : ((q_lane * socks_per_q + (q_step / g_chunk)) % total_socks);
                    op_socket sfd = s_idx == 0u ? t->fd : t->udp_candidates[s_idx - 1u];
                    uint16_t dport;
                    if (rot < 3u && tip1 != 0) {
                        unsigned band_qi = 0u;
                        if (!t->udp_own_addr_only && own_qn > 1u) {
                            band_qi = q_step < 80u ? 0u : (1u + (q_step - 80u) / 72u);
                            if (band_qi >= own_qn)
                                band_qi = own_qn - 1u;
                        }
                        int use_tip2 = dual_tip && (((band_qi + rot) & 1u) != 0u);
                        uint16_t base_tip = use_tip2 ? tip2 : tip1;
                        unsigned saw = (q_step * coprime_mul) % mod_p;
                        unsigned base_adv = (rot == 2u && dual_tip)
                                                ? ((rot * own_qn * slots_per_q) / 2u +
                                                   band_qi * ((slots_per_q + 1u) / 2u))
                                                : (rot * own_qn * slots_per_q + band_qi * slots_per_q);
                        dport = udp_pba_tip_advance(t->peer_udp_pba_lo, t->peer_udp_pba_hi,
                                                    base_tip, dual_tip, base_adv + lead + saw);
                    } else {
                        unsigned step_c = udp_coprime_step(t->udp_birthday_step ? t->udp_birthday_step : 251u,
                                                           peer_span);
                        uint32_t seed0 = t->punch_seed ? t->punch_seed : 17u;
                        uint32_t off = (seed0 + rot * 53u + k * step_c) % peer_span;
                        dport = (uint16_t)(t->peer_udp_pba_lo + off);
                    }
                    op_addr dst = peer;
                    op_addr_set_port(&dst, dport);
                    if (!udp_packet(sfd, &dst, 4, 0, message))
                        ++sent;
                }
                if (t->udp_own_addr_only) {
                    for (unsigned p = 0; p < peer_span; ++p) {
                        op_addr dst = peer;
                        op_addr_set_port(&dst, (uint16_t)(t->peer_udp_pba_lo + p));
                        if (!udp_packet(t->fd, &dst, 4, 0, message))
                            ++sent;
                    }
                }
                if (sub == 0u) {
                    if (t->udp_pool_blade_count == 0 && !t->udp_own_addr_only)
                        c->udp_prev_self_pkts += sent;
                    else if (t->udp_pool_blade_count == 0 && t->udp_own_addr_only)
                        c->udp_prev_self_pkts += total_socks;
                    char who[OP_ADDR_TEXT], bnote[232];
                    op_addr_text(&peer, who, sizeof(who));
                    snprintf(bnote, sizeof(bnote),
                             "UDP punch multiseq-PBA tx rotation %u/%u: %u packets across %u sockets to %s [%u..%u] (tips %u/%u)",
                             rot + 1u, UDP_PBA_MULTISEQ_TX_ROTS, sent, total_socks, who,
                             (unsigned)t->peer_udp_pba_lo, (unsigned)t->peer_udp_pba_hi,
                             (unsigned)tip1, (unsigned)tip2);
                    emit(c, FASTP2P_EVENT_TUNNEL, t->id, 0, bnote);
                }
            } else if (birthday_burst) {
                unsigned pass = (unsigned)t->sym_sprayed++;
                t->sym_spray_at = now + ((t->udp_punch_kind == 1 && pass < UDP_BIRTHDAY_SYM_PACED_PASSES)
                                             ? SYM_SPRAY_GAP
                                             : UDP_BIRTHDAY_SPRAY_GAP);
                if (pass == 0 && !t->udp_punch_kind) {
                    if (t->sym_base)
                        send_udp_centered(t->fd, peer, message, t->sym_base, 64, 1);
                    if (t->sym_alt_base)
                        send_udp_centered(t->fd, peer, message, t->sym_alt_base, 32, 1);
                }
                unsigned slots = udp_birthday_pass_slots(t->udp_punch_kind, pass);
                unsigned base_idx = udp_birthday_pass_base(t->udp_punch_kind, pass);
                unsigned sent = 0;
                for (unsigned s = 0; s < slots; ++s) {
                    uint16_t port = udp_birthday_port(t, base_idx + s);
                    op_addr dst = peer;
                    op_addr_set_port(&dst, port);
                    if (!udp_packet(t->fd, &dst, 4, 0, message))
                        ++sent;
                }
                unsigned cand_sent = 0;
                if (birthday_dual_tx && t->udp_candidate_count > 0 && pass < UDP_BIRTHDAY_SPRAY_ROUNDS &&
                    t->sym_base >= 1024u) {
                    uint16_t eff_base = udp_birthday_sym_shifted_base(t, now);
                    if (!eff_base)
                        eff_base = t->sym_base;
                    int dir = t->sym_up ? 1 : -1;
                    unsigned per_pass = UDP_DUAL_HARD_TX_SPAN / UDP_BIRTHDAY_SPRAY_ROUNDS;
                    for (unsigned c_idx = 0; c_idx < t->udp_candidate_count; ++c_idx) {
                        for (unsigned k = 0; k < 2u; ++k) {
                            unsigned seq_off = pass * per_pass +
                                               ((c_idx * 2u + k) % (per_pass ? per_pass : 64u)) + 1u;
                            uint16_t base_q = (t->sym_alt_base && (k & 1u)) ? t->sym_alt_base : eff_base;
                            uint16_t qport = (base_q < 32768u && dir > 0)
                                                 ? udp_port_half_wrap_add(base_q, dir * (int32_t)seq_off)
                                                 : tcp_port_wrap_add(base_q, dir * (int32_t)seq_off);
                            op_addr qdst = peer;
                            op_addr_set_port(&qdst, qport);
                            if (!udp_packet(t->udp_candidates[c_idx], &qdst, 4, 0, message))
                                ++cand_sent;
                        }
                    }
                }
                if (t->udp_pool_blade_count == 0)
                    c->udp_prev_self_pkts += sent + cand_sent;
                if (sent) {
                    char who[OP_ADDR_TEXT], bnote[224];
                    op_addr_text(&peer, who, sizeof(who));
                    if (cand_sent > 0) {
                        snprintf(bnote, sizeof(bnote),
                                 "UDP punch birthday spray: %u random + %u dual-hard seq ports to %s across %u sockets (pass %u/%u)",
                                 sent, cand_sent, who, t->udp_candidate_count + 1u, pass + 1, birthday_rounds);
                    } else {
                        snprintf(bnote, sizeof(bnote),
                                 "UDP punch birthday spray: %u random ports to %s (pass %u/%u)",
                                 sent, who, pass + 1, birthday_rounds);
                    }
                    emit(c, FASTP2P_EVENT_TUNNEL, t->id, 0, bnote);
                }
            }
            int send_candidates = !split_eim_rx && !split_eim_pair_tx &&
                                  !birthday_dual_rx && !hashed_multiseq_rx &&
                                  !pba_multiseq_rx && !multiseq_pba_tx &&
                                  (t->udp_candidate_count <= UDP_PUNCH_ARRAY ||
                                   !t->udp_candidates_tx_at || now >= t->udp_candidates_tx_at);
            if (send_candidates) {
                for (unsigned i = 0; i < t->udp_candidate_count; ++i)
                    udp_packet(t->udp_candidates[i], &peer, 4, 0, message);
                send_udp_candidate_blades(t, &peer, message, now, first);
                if (first && t->udp_pool_blade_count == 0 && t->udp_candidate_count > 0)
                    c->udp_prev_self_pkts += t->udp_candidate_count + 1u;
                if (t->udp_candidate_count > UDP_PUNCH_ARRAY)
                    t->udp_candidates_tx_at = now + (t->own_sym_dual_seq && t->udp_peer_cone
                                                         ? 500 * MS
                                                         : UDP_BIRTHDAY_KEEPALIVE_GAP);
            }
        }
        }
        if (predict_first && !skip_raw_peer)
            udp_packet(t->fd, &peer, 4, 0, message);
        if (!skip_raw_peer && t->peer_udp_blade_count > 0) {
            uint16_t main_p = op_addr_port(&peer);
            for (unsigned b = 0; b < t->peer_udp_blade_count; ++b) {
                op_addr bdst = t->peer_udp_blades[b].addr;
                if (main_p >= 1024u && !same_host(&bdst, &peer)) {
                    op_addr_set_port(&bdst, main_p);
                    udp_packet(t->fd, &bdst, 4, 0, message);
                }
                if (t->peer_udp_blades[b].port >= 1024u &&
                    t->peer_udp_blades[b].port != main_p) {
                    op_addr_set_port(&bdst, t->peer_udp_blades[b].port);
                    udp_packet(t->fd, &bdst, 4, 0, message);
                }
            }
        }
        if (t->udp_sub0_seen && t->udp_sub0_slot <= t->udp_candidate_count)
            udp_packet(t->udp_sub0_slot ? t->udp_candidates[t->udp_sub0_slot - 1] : t->fd,
                       &t->udp_sub0_from, 4, 1, message);
        if (first && !t->punch_tx_logged) {
            /* Name the endpoint with its port and how many sockets carry the spray: a
             * window spread over candidate sockets sends from ports the peer may have
             * to learn, so the count matters when nothing arrives. */
            t->punch_tx_logged = 1;
            char note[200], text[OP_ADDR_TEXT];
            op_addr_text(&peer, text, sizeof(text));
            snprintf(note, sizeof(note), "punch tx: %s to %s:%u peerWindow=%u sockets=%u sub=%d",
                     t->udp_punch_role == UDP_PUNCH_SEND ? "send" : "receive", text,
                     (unsigned)op_addr_port(&peer), (unsigned)t->sym_count,
                     t->udp_candidate_count + 1, 0);
            emit(c, FASTP2P_EVENT_TUNNEL, t->id, 0, note);
        }
        t->punch_next = now + punch_interval(now - t->punch_started);
        if ((unsigned)t->sym_sprayed > 0u && t->sym_spray_at > now && t->sym_spray_at < t->punch_next)
            t->punch_next = t->sym_spray_at;
        if (first && t->udp_punch_role == UDP_PUNCH_RECEIVE) {
            op_ju(message, "udpPunchReady", 1);
            push(c, t->peer, PUSH_READY, message);
            json_object_object_del(message, "udpPunchReady");
            emit(c, FASTP2P_EVENT_TUNNEL, t->id, 0, "UDP punch receiver prepared");
        } else if (first && t->udp_punch_role == UDP_PUNCH_SEND) {
            emit(c, FASTP2P_EVENT_TUNNEL, t->id, 0, "UDP punch sender started");
        }
    }
    read_udp_punch(c, ti, peer, message, now);
    json_object_put(message);
}

static void promote_cgn_quic_sidecar(fastp2p_client *c, int ti) {
    tunnel *t = &c->tunnels[ti];
    if (!t->cgn_quic || !opq_ready(t->cgn_quic))
        return;
    if (t->quic) {
        opq_free(t->quic);
        t->quic = NULL;
    }
    close_udp_candidates(t);
    probe_socket_close(t);
    if (t->fd >= 0) {
        op_close(t->fd);
        t->fd = -1;
    }
    if (t->cgn_udp_sidecar_fd >= 0) {
        t->fd = t->cgn_udp_sidecar_fd;
        t->cgn_udp_sidecar_fd = -1;
        t->local_port = socket_port(t->fd);
        t->udp_direct_port = 0;
    } else {
        t->udp_direct_port = c->public_port;
    }
    t->quic = t->cgn_quic;
    t->cgn_quic = NULL;
    struct sockaddr_storage cur_peer;
    op_socklen cur_len = 0;
    if (!opq_peer_endpoint(t->quic, &cur_peer, &cur_len) &&
        (size_t)cur_len <= sizeof(t->peer_addr.u.storage)) {
        memcpy(&t->peer_addr.u.storage, &cur_peer, (size_t)cur_len);
        t->peer_addr.len = cur_len;
        op_addr_normalize(&t->peer_addr);
        t->remote_port = op_addr_port(&t->peer_addr);
    }
    t->udp_punch_ack_until = 0;
    op_buffer_clear(&t->rx);
    op_buffer_clear(&t->tx);
    close_cgn_sidecar(t);
    t->state = T_QUIC;
    emit(c, FASTP2P_EVENT_TUNNEL, t->id, 0, "QUIC intra-CGNAT sidecar connected");
    if (t->server) {
        push(c, t->peer, 8, NULL);
    } else {
        uint8_t id8[8];
        op_put64(id8, t->id);
        tframe(t, TUN_HELLO, id8, sizeof(id8));
    }
}

static void tick_cgn_sidecar(fastp2p_client *c, int ti, uint64_t now) {
    tunnel *t = &c->tunnels[ti];
    if (!t->state || t->state == T_ACTIVE)
        return;
    if (t->transport == FASTP2P_TRANSPORT_QUIC) {
        if (!t->cgn_quic && t->cgn_udp_sidecar_fd < 0 && t->cgn_sidecar_due_at &&
            now >= t->cgn_sidecar_due_at) {
            t->cgn_sidecar_due_at = 0;
            op_addr cgn_ep;
            if (!op_addr_from_text(&cgn_ep, t->peer_cgn_wan_ip, t->peer_cgn_wan_port) &&
                cgnat_addr_v4(&cgn_ep)) {
                op_socket sfd = socket_bound(1, tunnel_source_text(c, t, OP_FAM_V4), 0, BIND_DEFAULT);
                if (sfd >= 0) {
                    if (!t->server) {
                        uint8_t id8[OPQ_DIRECT_ID_LEN];
                        op_put64(id8, t->id);
                        opq *sq = opq_dial_listener(sfd, &cgn_ep.u.sa, cgn_ep.len, id8, c->tls_host);
                        if (sq) {
                            t->cgn_udp_sidecar_fd = sfd;
                            t->cgn_quic = sq;
                        } else {
                            op_close(sfd);
                        }
                    } else {
                        t->cgn_udp_sidecar_fd = sfd;
                        t->cgn_udp_next_tx_at = now;
                    }
                }
            }
        }
        if (t->server && !t->cgn_quic && t->cgn_udp_sidecar_fd >= 0) {
            op_addr cgn_ep;
            if (now >= t->cgn_udp_next_tx_at &&
                !op_addr_from_text(&cgn_ep, t->peer_cgn_wan_ip, t->peer_cgn_wan_port) &&
                cgnat_addr_v4(&cgn_ep)) {
                json_object *ping = json_object_new_object();
                op_ju(ping, "id", t->id);
                udp_packet(t->cgn_udp_sidecar_fd, &cgn_ep, 4, 0, ping);
                json_object_put(ping);
                t->cgn_udp_next_tx_at = now + 200 * MS;
            }
            for (int k = 0; k < 8; ++k) {
                uint8_t pkt[2048];
                op_addr from = {0};
                from.len = (op_socklen)sizeof(from.u.storage);
                op_ssize n = op_recvfrom(t->cgn_udp_sidecar_fd, pkt, sizeof(pkt), MSG_DONTWAIT,
                                         &from.u.sa, &from.len);
                if (n < 0)
                    break;
                op_addr_normalize(&from);
                uint8_t id8[OPQ_DIRECT_ID_LEN];
                if (!cgnat_addr_v4(&from) || !opq_initial_tunnel_id(pkt, (size_t)n, id8) ||
                    op_u64(id8) != t->id)
                    continue;
                opq *sq = opq_new(t->cgn_udp_sidecar_fd, &from.u.sa, from.len, 1, NULL);
                if (sq && !opq_receive(sq, pkt, (size_t)n)) {
                    t->cgn_quic = sq;
                } else {
                    opq_free(sq);
                }
                break;
            }
        }
        if (t->cgn_quic) {
            if (opq_step(t->cgn_quic)) {
                close_cgn_sidecar(t);
                return;
            }
            if (opq_ready(t->cgn_quic))
                promote_cgn_quic_sidecar(c, ti);
        }
        return;
    }
    if (!t->cgn_sidecar_state && t->cgn_sidecar_fd < 0 && t->cgn_sidecar_due_at &&
        now >= t->cgn_sidecar_due_at) {
        t->cgn_sidecar_due_at = 0;
        op_addr cgn_ep;
        if (!op_addr_from_text(&cgn_ep, t->peer_cgn_wan_ip, t->peer_cgn_wan_port) &&
            cgnat_addr_v4(&cgn_ep)) {
            op_socket sfd = socket_bound(0, tunnel_source_text(c, t, OP_FAM_V4), 0, BIND_DEFAULT);
            if (sfd >= 0) {
                if (!op_connect(sfd, &cgn_ep.u.sa, cgn_ep.len) || errno == EINPROGRESS) {
                    t->cgn_sidecar_fd = sfd;
                    t->cgn_sidecar_state = 1;
                } else {
                    op_close(sfd);
                }
            }
        }
    }
    if (!t->cgn_sidecar_state || t->cgn_sidecar_fd < 0)
        return;
    if (t->cgn_sidecar_state == 1) {
        int ready = connect_ready(t->cgn_sidecar_fd);
        if (ready < 0) {
            close_cgn_sidecar(t);
            return;
        }
        if (ready > 0) {
            uint8_t id[8];
            op_put64(id, t->id);
            if (op_frame_add(&t->cgn_sidecar_tx, 4, 2, id, sizeof(id))) {
                close_cgn_sidecar(t);
                return;
            }
            t->cgn_sidecar_state = 2;
        }
    }
    if (t->cgn_sidecar_state == 2) {
        if (flush(t->cgn_sidecar_fd, &t->cgn_sidecar_tx) ||
            read_socket(t->cgn_sidecar_fd, &t->cgn_sidecar_rx, 4096)) {
            close_cgn_sidecar(t);
            return;
        }
        uint16_t main, sub;
        uint8_t *body = NULL;
        size_t length = 0;
        int frame = op_frame_take(&t->cgn_sidecar_rx, &main, &sub, &body, &length);
        if (!frame)
            return;
        int acknowledged = frame > 0 && main == 4 && sub == 3 && length == 8 &&
                           op_u64(body) == t->id;
        free(body);
        if (!acknowledged) {
            close_cgn_sidecar(t);
            return;
        }
        if (t->fd >= 0)
            op_close(t->fd);
        t->fd = t->cgn_sidecar_fd;
        t->cgn_sidecar_fd = -1;
        t->cgn_sidecar_state = 0;
        op_buffer_clear(&t->rx);
        op_buffer_clear(&t->tx);
        t->rx = t->cgn_sidecar_rx;
        memset(&t->cgn_sidecar_rx, 0, sizeof(t->cgn_sidecar_rx));
        op_buffer_clear(&t->cgn_sidecar_tx);
        emit(c, FASTP2P_EVENT_TUNNEL, t->id, 0, "TCP intra-CGNAT sidecar connected");
        tunnel_active(c, ti);
    }
}

static void drain_quic_oversized_datagrams(fastp2p_client *c, tunnel *t) {
    if (!c || !t || !t->quic)
        return;
    uint8_t dgram[4 + FP_SDWAN_MTU + 64];
    size_t dlen;
    while (t->state && t->quic &&
           (dlen = opq_pop_oversized_datagram(t->quic, dgram, sizeof(dgram))) > 0) {
        if (dlen < 4u || op_u16(dgram) != 4u || op_u16(dgram + 2) != TUN_SDWAN_IPV4)
            continue;
        if (tunnel_ready(t) && !tseal(c, t, TUN_SDWAN_IPV4, dgram + 4, dlen - 4u))
            c->tunnel_dirty_tx = 1;
    }
}

static void tick_tunnel(fastp2p_client *c, int ti, uint64_t now) {
    tunnel *t = &c->tunnels[ti];
    if (!t->state)
        return;
    if (t->state == T_TCP_SAMPLE && t->tcp_sample) {
        int sampled = (t->tcp_sample_blades || t->tcp_sample_subpools)
                          ? fp_tcp_blade_sample_step(t->tcp_sample, now)
                          : t->tcp_sample_alloc
                                ? fp_tcp_alloc_sample_step(t->tcp_sample, now, &t->tcp_step, &t->tcp_last_port)
                                : fp_tcp_punch_sample_step(t->tcp_sample, now, &t->tcp_mapping, &t->tcp_last_port);
        int expired = now >= t->deadline;
        if (!sampled && !expired)
            sampled = -1; /* still running: keep the probe state and fall through */
        if (sampled >= 0) {
            if (t->tcp_sample_blades) {
                if (expired && !sampled)
                    fp_tcp_blade_sample_finish(t->tcp_sample, now);
                const fp_tcp_family *cat = &c->tcp_nat.family[t->family];
                if (!c->tcp_blade_count && cat->collected)
                    tcp_blades_update(c->tcp_blades, &c->tcp_blade_count, cat->mapped,
                                      cat->samples, cat->measured_at ? cat->measured_at : now);
                if (t->tcp_sample->samples)
                    tcp_blades_update(c->tcp_blades, &c->tcp_blade_count, t->tcp_sample->mapped,
                                      t->tcp_sample->samples, now);
                t->pool_blade_count = tcp_blades_export(c->tcp_blades, c->tcp_blade_count, now,
                                                        t->pool_blades, TCP_POOL_ADDR_MAX);
                if (t->mapped_ip[0] && t->mapped_port >= 1024u &&
                    t->pool_blade_count < TCP_POOL_ADDR_MAX) {
                    op_addr mapped_ep;
                    if (!op_addr_from_text(&mapped_ep, t->mapped_ip, t->mapped_port)) {
                        int covered = 0;
                        for (unsigned i = 0; i < t->pool_blade_count; ++i) {
                            if (!same_host(&t->pool_blades[i].addr, &mapped_ep))
                                continue;
                            uint16_t d1 = tcp_port_fwd_diff(t->mapped_port, t->pool_blades[i].port);
                            uint16_t d2 = tcp_port_fwd_diff(t->pool_blades[i].port, t->mapped_port);
                            if ((d1 < d2 ? d1 : d2) <= 1024u) {
                                covered = 1;
                                break;
                            }
                        }
                        if (!covered) {
                            unsigned slot = t->pool_blade_count++;
                            memset(&t->pool_blades[slot], 0, sizeof(t->pool_blades[slot]));
                            t->pool_blades[slot].addr = mapped_ep;
                            t->pool_blades[slot].port = t->mapped_port;
                            t->pool_blades[slot].rate = 0;
                            t->pool_blades[slot].at = now;
                        }
                    }
                }
                op_addr fresh_seen[TCP_POOL_ADDR_MAX];
                for (unsigned i = 0; i < t->pool_blade_count; ++i)
                    fresh_seen[i] = t->pool_blades[i].addr;
                t->pool_addr_count = tcp_pool_addrs_from(fresh_seen, t->pool_blade_count,
                                                         t->pool_addrs, TCP_POOL_ADDR_MAX);
                t->pool_span_count = tcp_pool_spans_from(fresh_seen, t->pool_blade_count,
                                                         t->pool_lo, t->pool_hi, TCP_POOL_SPAN_MAX);
                tcp_pool_narrow(t->pool_addr_count, t->pool_lo, t->pool_hi, t->pool_span_count);
                if (t->tcp_sample->samples)
                    t->tcp_last_port = op_addr_port(&t->tcp_sample->mapped[t->tcp_sample->samples - 1]);
                else if (t->pool_blade_count)
                    t->tcp_last_port = t->pool_blades[0].port;
                if (t->pool_blade_count) {
                    char first[OP_ADDR_TEXT] = "";
                    op_addr_text(&t->pool_blades[0].addr, first, sizeof(first));
                    char bnote[224];
                    snprintf(bnote, sizeof(bnote),
                             "TCP blade pool: %u blades (%u fresh; first %s:%u rate %u/s)",
                             t->pool_blade_count, t->tcp_sample->samples, first,
                             (unsigned)t->pool_blades[0].port, (unsigned)t->pool_blades[0].rate);
                    emit(c, FASTP2P_EVENT_TUNNEL, t->id, 0, bnote);
                }
            } else {
                int per_dest_hashed = (t->family == OP_FAM_V4) &&
                                      tcp_catalog_per_dest_hashed(&c->tcp_nat.family[OP_FAM_V4]);
                if (t->tcp_sample_subpools) {
                    if (expired && !sampled)
                        fp_tcp_blade_sample_finish(t->tcp_sample, now);
                    t->tcp_step = 0;
                    t->tcp_step_strict = 0;
                    t->tcp_mapping = FP_TCP_MAP_NONE;
                    t->tcp_rate = 0;
                    t->tcp_last_port = t->mapped_port;
                    for (unsigned i = 0; i < t->tcp_sample->samples && i < FP_TCP_PROBE_MAX; ++i) {
                        uint16_t sp = op_addr_port(&t->tcp_sample->mapped[i]);
                        if (sp >= 1024u)
                            t->tcp_last_port = sp;
                    }
                    char snote[160];
                    snprintf(snote, sizeof(snote),
                             "TCP subpool samples: %u parallel probes completed",
                             t->tcp_sample->samples);
                    emit(c, FASTP2P_EVENT_TUNNEL, t->id, 0, snote);
                } else if (t->tcp_sample_alloc) {
                    /* Name the outcome: "no movement" in the peer's log can mean a
                     * random allocator or a sample that never completed, and the two
                     * call for different next steps. */
                    unsigned samples = t->tcp_sample->samples;
                    if (per_dest_hashed) {
                        t->tcp_step = 0;
                        t->tcp_step_strict = 0;
                        c->tcp_cached_step = 0;
                        c->tcp_cached_step_at = 0;
                    } else if (t->tcp_step && t->mapped_port >= 1024u && t->tcp_last_port >= 1024u) {
                        uint16_t d1 = tcp_port_fwd_diff(t->mapped_port, t->tcp_last_port);
                        uint16_t d2 = tcp_port_fwd_diff(t->tcp_last_port, t->mapped_port);
                        if ((d1 < d2 ? d1 : d2) > 256u) {
                            /* mapped_port (gateway probe) and tcp_sample landed in two distinct
                             * active CGNAT queues (e.g. 22788 vs 10527, or 32881 vs 4502):
                             * clear single-queue step so dual-queue pool spans are published. */
                            t->tcp_step = 0;
                            t->tcp_step_strict = 0;
                            c->tcp_cached_step = 0;
                            c->tcp_cached_step_at = 0;
                        }
                    }
                    char note[128];
                    if (t->tcp_step) {
                        int strict_delta = 0;
                        uint16_t strict_port = 0;
                        t->tcp_step_strict =
                            (fp_tcp_alloc_delta(t->tcp_sample->mapped, samples, &strict_delta,
                                                &strict_port) == 1 &&
                             strict_delta == t->tcp_step &&
                             abs(strict_delta) >= 1 && abs(strict_delta) <= 16)
                                ? 1
                                : 0;
                        c->tcp_cached_step = t->tcp_step;
                        c->tcp_cached_step_at = now;
                        snprintf(note, sizeof(note), "TCP allocation samples: %u, step %+d%s (prediction possible)",
                                 samples, t->tcp_step, t->tcp_step_strict ? " [strict]" : "");
                    } else if (samples >= 3) {
                        t->tcp_step_strict = 0;
                        c->tcp_cached_step = 0;
                        c->tcp_cached_step_at = 0;
                        snprintf(note, sizeof(note), "TCP allocation samples: %u, no constant step (random allocation)",
                                 samples);
                    } else {
                        int fallback_step = c->tcp_cached_step;
                        if (!fallback_step) {
                            fallback_step = tcp_catalog_inferred_step(&c->tcp_nat.family[t->family]);
                            if (fallback_step) {
                                c->tcp_cached_step = fallback_step;
                                c->tcp_cached_step_at = now;
                            }
                        }
                        if (fallback_step && t->mapped_port) {
                            t->tcp_step = fallback_step;
                            uint16_t sample_last =
                                samples ? op_addr_port(&t->tcp_sample->mapped[samples - 1]) : 0;
                            t->tcp_last_port = sample_last ? sample_last : t->mapped_port;
                            snprintf(note, sizeof(note),
                                     "TCP allocation samples: %u, using fallback step %+d from port %u",
                                     samples, t->tcp_step, (unsigned)t->tcp_last_port);
                        } else {
                            snprintf(note, sizeof(note), "TCP allocation samples: %u, no constant step (too few answers)",
                                     samples);
                        }
                    }
                    emit(c, FASTP2P_EVENT_TUNNEL, t->id, 0, note);
                    /* A measured step is also a movement: publish it so the peer dials
                     * the computed port instead of a blind window. */
                    t->tcp_mapping = t->tcp_step > 0 ? FP_TCP_MAP_INCREMENT
                                     : t->tcp_step < 0 ? FP_TCP_MAP_DECREMENT : FP_TCP_MAP_NONE;
                    t->tcp_rate = t->tcp_step ? tcp_alloc_bg_rate(t->tcp_sample, t->tcp_step, now) : 0;
                }
                /* The pool has to cover every address this measurement saw, not the one a single
                 * destination happened to return. */
                op_addr seen[FP_TCP_PROBE_MAX * 2 + 1];
                unsigned nseen = tcp_pool_collect_with_mapped(&c->tcp_nat.family[t->family], t->tcp_sample,
                                                              t->mapped_ip, t->mapped_port, seen,
                                                              FP_TCP_PROBE_MAX * 2 + 1);
                t->pool_addr_count = tcp_pool_addrs_from(seen, nseen, t->pool_addrs, TCP_POOL_ADDR_MAX);
                t->pool_dir = 0;
                t->pool_span_count = 0;
                if (!per_dest_hashed) {
                    uint16_t mapped_adj = t->mapped_port;
                    if (t->pool_addr_count == 1 && t->tcp_sample &&
                        t->tcp_sample->samples >= (t->tcp_sample_subpools ? 1u : 3u)) {
                        op_addr dq_samples[FP_TCP_PROBE_MAX + 1];
                        unsigned ndq = 0;
                        unsigned dq_rate_pre = tcp_pool_dual_queue_rate(t->tcp_sample, now, &t->pool_dir);
                        if (mapped_adj >= 1024u && t->probes[OP_FAM_V4].last_rx &&
                            now > t->probes[OP_FAM_V4].last_rx + 80 * MS) {
                            double dt_p = (double)(now - t->probes[OP_FAM_V4].last_rx) / (double)NS;
                            if (dt_p > 3.0)
                                dt_p = 3.0;
                            unsigned r_p = dq_rate_pre ? dq_rate_pre
                                                       : (c->tcp_dq_rate ? c->tcp_dq_rate : 68u);
                            int dir_p = t->pool_dir != 0 ? (t->pool_dir > 0 ? 1 : -1) : 1;
                            int half_p = (mapped_adj < 32768u &&
                                          op_addr_port(&t->tcp_sample->mapped[0]) < 32768u)
                                             ? 1
                                             : 0;
                            mapped_adj = tcp_dq_project_port(
                                mapped_adj, dir_p * (int32_t)((double)r_p * dt_p + 0.5), half_p);
                        }
                        int skip_mapped_adj = 0;
                        if (t->tcp_sample_subpools && mapped_adj >= 1024u) {
                            for (unsigned i = 0; i < t->tcp_sample->samples && i < FP_TCP_PROBE_MAX; ++i) {
                                uint16_t sp = op_addr_port(&t->tcp_sample->mapped[i]);
                                if (sp >= 1024u && abs((int)sp - (int)mapped_adj) <= 256) {
                                    skip_mapped_adj = 1;
                                    break;
                                }
                            }
                        }
                        if (!skip_mapped_adj && t->mapped_ip[0] && mapped_adj >= 1024u &&
                            !op_addr_from_text(&dq_samples[0], t->mapped_ip, mapped_adj) &&
                            same_host(&dq_samples[0], &t->tcp_sample->mapped[0]))
                            ++ndq;
                        for (unsigned i = 0; i < t->tcp_sample->samples && i < FP_TCP_PROBE_MAX; ++i)
                            dq_samples[ndq++] = t->tcp_sample->mapped[i];
                        t->pool_span_count = tcp_pool_dual_queue_spans(
                            dq_samples, ndq, t->pool_lo, t->pool_hi, TCP_POOL_SPAN_MAX);
                        if (!t->pool_span_count &&
                            (t->tcp_sample_subpools ||
                             (c->tcp_dq_port[0] != 0 && !strcmp(c->tcp_dq_ip, t->mapped_ip)))) {
                            t->pool_dir = 1;
                            for (unsigned i = 0; i < ndq && t->pool_span_count < TCP_POOL_SPAN_MAX; ++i) {
                                uint16_t sp = op_addr_port(&dq_samples[i]);
                                if (sp < 1024u)
                                    continue;
                                int dup = 0;
                                for (unsigned s = 0; s < t->pool_span_count; ++s) {
                                    if (sp + 128u >= t->pool_lo[s] && sp <= t->pool_hi[s] + 128u) {
                                        if (sp + TCP_DUAL_QUEUE_FWD_PAD > t->pool_hi[s])
                                            t->pool_hi[s] = (unsigned)sp + TCP_DUAL_QUEUE_FWD_PAD <= 65535u
                                                                ? (uint16_t)(sp + TCP_DUAL_QUEUE_FWD_PAD)
                                                                : 65535u;
                                        dup = 1;
                                        break;
                                    }
                                }
                                if (!dup) {
                                    unsigned slot = t->pool_span_count++;
                                    t->pool_lo[slot] = sp > TCP_DUAL_QUEUE_BACK_PAD
                                                           ? (uint16_t)(sp - TCP_DUAL_QUEUE_BACK_PAD)
                                                           : 1024u;
                                    t->pool_hi[slot] = (unsigned)sp + TCP_DUAL_QUEUE_FWD_PAD <= 65535u
                                                           ? (uint16_t)(sp + TCP_DUAL_QUEUE_FWD_PAD)
                                                           : 65535u;
                                }
                            }
                        }
                    }
                    if (t->pool_span_count > 0) {
                        unsigned dq_rate = tcp_pool_dual_queue_rate(t->tcp_sample, now, &t->pool_dir);
                        if (!t->tcp_rate && dq_rate > 0)
                            t->tcp_rate = dq_rate;
                        tcp_dq_remember_and_fill(c, t, now);
                        if (!t->pool_dir &&
                            (t->tcp_sample_subpools ||
                             (c->tcp_dq_port[0] != 0 && !strcmp(c->tcp_dq_ip, t->mapped_ip))))
                            t->pool_dir = c->nat[OP_FAM_V4].type == NAT_EASY_SYM_DEC ? -1 : 1;
                        if (!t->tcp_rate && c->tcp_dq_rate > 0)
                            t->tcp_rate = c->tcp_dq_rate;
                    }
                    if (!t->pool_span_count)
                        t->pool_span_count = tcp_pool_spans_from(seen, nseen, t->pool_lo, t->pool_hi,
                                                                 TCP_POOL_SPAN_MAX);
                    tcp_pool_narrow(t->pool_addr_count, t->pool_lo, t->pool_hi, t->pool_span_count);
                    tcp_pool_prioritize_port(t->pool_lo, t->pool_hi, t->pool_span_count, mapped_adj);
                } else if (t->pool_addr_count > 1) {
                    t->pool_span_count = tcp_pool_spans_from(seen, nseen, t->pool_lo, t->pool_hi,
                                                             TCP_POOL_SPAN_MAX);
                    tcp_pool_narrow(t->pool_addr_count, t->pool_lo, t->pool_hi, t->pool_span_count);
                }
                for (unsigned i = 0; i < t->tcp_sample->samples && i < FP_TCP_PROBE_MAX; ++i) {
                    char via[OP_ADDR_TEXT], seen_text[OP_ADDR_TEXT], note[256];
                    op_addr_text(&t->tcp_sample->target_used[i], via, sizeof(via));
                    op_addr_text(&t->tcp_sample->mapped[i], seen_text, sizeof(seen_text));
                    snprintf(note, sizeof(note), "TCP mapping via %s:%u -> %s:%u", via,
                             (unsigned)op_addr_port(&t->tcp_sample->target_used[i]), seen_text,
                             (unsigned)op_addr_port(&t->tcp_sample->mapped[i]));
                    emit(c, FASTP2P_EVENT_TUNNEL, t->id, 0, note);
                }
                if (t->pool_addr_count && t->pool_span_count) {
                    char note[224];
                    snprintf(note, sizeof(note),
                             "TCP pool: %u addresses x %u port spans (first %u-%u)",
                             t->pool_addr_count, t->pool_span_count, (unsigned)t->pool_lo[0],
                             (unsigned)t->pool_hi[0]);
                    emit(c, FASTP2P_EVENT_TUNNEL, t->id, 0, note);
                }
                if (!per_dest_hashed && t->pool_addr_count <= 1 && t->tcp_sample &&
                    t->tcp_sample->samples >= 3) {
                    uint16_t sports[FP_TCP_PROBE_MAX + 1];
                    size_t sn = 0;
                    if (t->mapped_port >= 1024u) {
                        append_sample_port(sports, &sn, FP_TCP_PROBE_MAX + 1, t->mapped_port);
                        tcp_pba_env_note(c, t->mapped_ip, t->mapped_port);
                    }
                    for (unsigned i = 0; i < t->tcp_sample->samples && i < FP_TCP_PROBE_MAX; ++i)
                        if (t->tcp_sample->mapped[i].len) {
                            uint16_t sp = op_addr_port(&t->tcp_sample->mapped[i]);
                            append_sample_port(sports, &sn, FP_TCP_PROBE_MAX + 1, sp);
                            tcp_pba_env_note(c, t->mapped_ip, sp);
                        }
                    fp_tcp_port_model smodel;
                    uint16_t slo = 0, shi = 0;
                    uint16_t anchor = t->tcp_last_port ? t->tcp_last_port : t->mapped_port;
                    if (tcp_pba_env_bounds(c, t->mapped_ip, anchor, &slo, &shi) ||
                        (sn >= 4 && fp_tcp_classify_ports(sports, sn, 0, &smodel) == 0 &&
                         pba_anchor_bounds(&smodel, anchor, &slo, &shi))) {
                        t->tcp_own_pba_lo = slo;
                        t->tcp_own_pba_hi = shi;
                        c->tcp_cached_pba_lo = slo;
                        c->tcp_cached_pba_hi = shi;
                        snprintf(c->tcp_cached_pba_ip, sizeof(c->tcp_cached_pba_ip), "%s", t->mapped_ip);
                    } else if (detect_tcp_pba_block(c, t, &slo, &shi)) {
                        t->tcp_own_pba_lo = slo;
                        t->tcp_own_pba_hi = shi;
                    }
                    if (t->tcp_own_pba_hi > t->tcp_own_pba_lo)
                        compute_pba_tips(sports, sn, t->tcp_own_pba_lo, t->tcp_own_pba_hi,
                                         &t->tcp_own_pba_tip1, &t->tcp_own_pba_tip2);
                }
                t->own_tcp_multi_subpool =
                    (!per_dest_hashed && t->pool_addr_count == 1 && t->pool_dir != 0 &&
                     t->pool_span_count >= 2u && t->tcp_own_pba_hi <= t->tcp_own_pba_lo &&
                     !c->tcp_nat.family[OP_FAM_V4].addr_only_dep)
                        ? 1
                        : 0;
            }
            if (t->tcp_sample->last_sample_at)
                t->tcp_sample_at = t->tcp_sample->last_sample_at;
            else if (t->tcp_sample->samples)
                t->tcp_sample_at = now;
            fp_tcp_punch_sample_free(t->tcp_sample);
            t->tcp_sample = NULL;
            t->tcp_sample_alloc = 0;
            t->tcp_sample_blades = 0;
            t->tcp_sample_subpools = 0;
            probe_complete(c, ti);
            if (!t->state)
                return;
        }
    }
    if (t->state == T_UDP_SAMPLE) {
        udp_blade_sample_tick(c, ti, now);
        return;
    }
    /* A tunnel that is still probing owns its deadline: dropping the preferred
     * family must not close a tunnel whose other family already answered. */
    if (t->state != T_ACTIVE && t->state != T_PROBE && now > t->deadline) {
        /* A mapping probe that never answered leaves the peer without a reply; the
         * fallback keeps a no-relay link alive instead of timing the tunnel out. */
        if (probe_fallback_mapping(c, ti))
            return;
        /* Name the peer: several tunnels run at once and the bare message made it
         * impossible to tell which one timed out. */
        char why[160];
        snprintf(why, sizeof(why), "tunnel establishment timed out (peer %s, mode %s, state %d)",
                 t->peer, t->mode, (int)t->state);
        close_tunnel(c, ti, why);
        return;
    }
    if (t->state == T_PROBE) {
        if (!probe_running(t)) {
            close_tunnel(c, ti, "NAT probe could not start");
            return;
        }
        if (probe_round(c, ti, now) < 0)
            return;
        if (!t->state)
            return;
    }
    if (t->state == T_TIME && now >= t->at) {
        /* Pick the family and point the tunnel at that exact tuple. A direct
         * request (tcp4/intranet/udp4) has no mapping observation to choose
         * from; it keeps the historical text target learned from the peer. */
        int family = choose_punch_family(c, t);
        if (family < 0)
            family = t->peer_ready[OP_FAM_V4] ? OP_FAM_V4
                   : t->peer_ready[OP_FAM_V6] ? OP_FAM_V6
                                              : t->family;
        if (!family_usable(c, t, family)) {
            /* Nothing to aim at: say which half is missing, otherwise the tunnel just
             * sits in T_TIME until its deadline and the log names only the timeout. */
            char why[240];
            snprintf(why, sizeof(why),
                     "no usable punch endpoint for %s (family=%d mapped v4=%u/%s v6=%u/%s peer v4=%s/%d v6=%s/%d)",
                     t->peer, family, (unsigned)t->mapped_ports[OP_FAM_V4], t->mapped_text[OP_FAM_V4],
                     (unsigned)t->mapped_ports[OP_FAM_V6], t->mapped_text[OP_FAM_V6],
                     t->peer_text[OP_FAM_V4], (int)t->peer_ready[OP_FAM_V4],
                     t->peer_text[OP_FAM_V6], (int)t->peer_ready[OP_FAM_V6]);
            emit(c, FASTP2P_EVENT_TUNNEL, t->id, 0, why);
        }
        if (family_usable(c, t, family)) {
            if (use_punch_family(c, ti, family)) {
                close_tunnel(c, ti, "could not prepare the peer address family");
                return;
            }
        } else if (!punch_family_available(c, family)) {
            /* The peer asked for a family this host has no address in. Answer in the
             * one we do have when the peer published there; otherwise stay quiet with
             * the listener up - the peer keeps dialling our known port for the whole
             * window, and closing here ended the round before its SYN had a chance. */
            int other = family == OP_FAM_V6 ? OP_FAM_V4 : OP_FAM_V6;
            if (family_usable(c, t, other) && use_punch_family(c, ti, other) == 0) {
                char note[160];
                snprintf(note, sizeof(note), "peer chose family %d, answering in family %d", family, other);
                emit(c, FASTP2P_EVENT_TUNNEL, t->id, 0, note);
            } else {
                emit(c, FASTP2P_EVENT_TUNNEL, t->id, 0,
                     "peer published no usable endpoint; listening only this round");
                tcp_punch_listen(c, ti);
                t->at = t->deadline + 1;
                return;
            }
        } else if (!t->peer_addr.len &&
                   op_addr_from_text(&t->peer_addr, t->ip, t->remote_port)) {
            close_tunnel(c, ti, "invalid peer address");
            return;
        }
        if (t->transport == FASTP2P_TRANSPORT_QUIC && !strcmp(t->mode, "udppunch")) {
            int f = t->family >= 0 && t->family < OP_FAM_COUNT ? t->family : OP_FAM_V4;
            if (t->fd < 0 && t->probes[f].fd >= 0) {
                if (t->probes[f].borrowed)
                    adopt_borrowed_probe(c, t, f);
                else {
                    t->fd = t->probes[f].fd;
                    t->probes[f].fd = -1;
                }
            }
            if (t->fd < 0)
                t->fd = socket_bound(1, tunnel_source_text(c, t, f), t->local_port, 1);
            if (t->fd < 0 || !t->peer_addr.len) {
                close_tunnel(c, ti, "UDP punch socket unavailable");
                return;
            }
            if (!t->lan && !t->relay_wait && f == OP_FAM_V4 && t->same_cgn_pool &&
                t->peer_cgn_wan_port && t->peer_cgn_wan_ip[0] && !t->cgn_quic &&
                t->cgn_udp_sidecar_fd < 0 && !t->cgn_sidecar_due_at &&
                fastp2p_env_enabled("FASTP2P_CGN_SIDECAR", 1)) {
                /* Hard Invariant 2: defer isolated UDP sidecar socket by 50 ms after
                 * port sampling and initial public UDP burst. */
                t->cgn_sidecar_due_at = now + 50 * MS;
            }
            if (!t->server && t->udp_direct_port) {
                uint8_t id[OPQ_DIRECT_ID_LEN];
                op_put64(id, t->id);
                op_addr_set_port(&t->peer_addr, t->udp_direct_port);
                t->quic = opq_dial_listener(t->fd, &t->peer_addr.u.sa, t->peer_addr.len, id, c->tls_host);
                t->state = T_QUIC;
                int fast_lan_xsub = t->lan && t->lan_cross_subnet &&
                                    fastp2p_env_enabled("FASTP2P_LAN_FAST_FAIL", 1);
                t->deadline = now + (t->lan ? (t->lan_cross_subnet
                                                   ? (fast_lan_xsub ? 350 * MS : 800 * MS)
                                                   : 1500 * MS)
                                            : UDP_DIRECT_WAIT);
                if (!t->quic || tframe(t, TUN_HELLO, id, sizeof(id))) {
                    close_tunnel(c, ti, "UDP peer listener dial could not start");
                    return;
                }
            } else {
                t->state = T_PUNCH;
                t->punch_next = 0;
                t->punch_started = now;
            }
        } else
            start_underlay(c, ti);
    }
    if (t->state == T_TCP_DIRECT_CONNECT || t->state == T_TCP_DIRECT_ACK) {
        tick_tcp_direct(c, ti, now);
        return;
    }
    if (t->state == T_PUNCH)
        tick_udp_punch(c, ti, now);
    if (t->state == T_UNDERLAY && t->notified)
        start_underlay(c, ti);
    /* The chosen receiver retransmits its reply until the sender's QUIC
     * handshake confirms that the reply reached the winning endpoint. */
    if (now < t->udp_punch_ack_until && now >= t->punch_next &&
        (t->state == T_UNDERLAY || (t->state == T_QUIC && !opq_ready(t->quic)))) {
        json_object *reply = json_object_new_object();
        op_ju(reply, "id", t->id);
        udp_packet(t->fd, &t->peer_addr, 4, 1, reply);
        if (t->udp_dual_punch || t->udp_punch_order)
            udp_packet(t->fd, &t->peer_addr, 4, 2, reply);
        json_object_put(reply);
        t->punch_next = now + 100 * MS;
    }
    if (t->state == T_TCP_CONNECT && t->tcp_predict_until && now >= t->tcp_predict_until) {
        /* The predicted port can miss even when the original mapped endpoint
         * works. Use the rest of the original budget for the standard punch. */
        close_tcp_candidates(t);
        tcp_array_close(c, t);
        tcp_spray_close(c, t);
        t->array_width = 0;
        if (t->fd >= 0)
            op_close(t->fd);
        t->fd = -1;
        t->tcp_predict_until = 0;
        t->tcp_predict_role = TCP_PREDICT_NONE;
        t->tcp_attempts = 0;
        emit(c, FASTP2P_EVENT_TUNNEL, t->id, 0, "TCP NAT prediction timed out; trying the observed endpoint");
        tcp_punch_dial(c, ti, now);
    }
    if (t->state == T_TCP_CONNECT && t->tcp_predict_role)
        tcp_predict_tick(c, ti, now);
    /* Held spray sockets can complete a simultaneous open at any time while parked. */
    if (t->state == T_TCP_CONNECT && t->spray_until) {
        (void)tcp_spray_tick(c, ti, now);
        if (!t->state)
            return;
    }
    /* The dialler's source-port array owns the attempt while it is armed. */
    if (t->state == T_TCP_CONNECT && t->array_count) {
        (void)tcp_array_tick(c, ti, now);
        if (!t->state)
            return;
    }
    if (t->state == T_TCP_CONNECT) {
        if (t->spray_deferred && t->tcp_retry_at && now >= t->tcp_retry_at) {
            t->spray_deferred = 0;
            t->tcp_retry_at = 0;
            int predicted = !t->peer_blade_count && t->peer_tcp_step != 0 && t->peer_tcp_last_port != 0;
            if (predicted)
                tcp_punch_predict(c, ti);
            else
                tcp_punch_spray(c, ti);
            int listened = tcp_punch_listen_try(c, ti, 0) == 0;
            if (listened || t->spray_count > 0) {
                t->deadline = now + 30 * NS;
                emit(c, FASTP2P_EVENT_TUNNEL, t->id, 0,
                     t->peer_blade_count > 0
                         ? (listened ? "TCP blade spray launched and parked listening"
                                     : "TCP blade spray launched (listener unavailable)")
                         : predicted
                               ? (listened ? "TCP opener predicted spray launched and parked listening"
                                           : "TCP opener predicted spray launched (listener unavailable)")
                               : (listened ? "TCP birthday spray launched and parked listening"
                                           : "TCP birthday spray launched (listener unavailable)"));
            } else {
                close_tunnel(c, ti, "TCP punch listener failed");
                return;
            }
        }
        if (t->state && t->tcp_v2 && !t->spray_deferred && t->fd < 0 && t->tcp_retry_at &&
            now >= t->tcp_retry_at)
            tcp_punch_dial(c, ti, now);
        if (!t->state) return;
        /* Completion first, deadline second: a connect that finishes as the window
         * closes must count as success. */
        int rv = t->fd >= 0 ? connect_ready(t->fd) : 0;
        if (rv == 0 && t->tcp_v2 && t->fd >= 0 && now >= t->tcp_attempt_deadline) {
            int hs = tcp_socket_handshake_state(t->fd);
            if (hs == 2) {
                rv = 1;
            } else if (hs == 1 && !t->fd_syn_recv_ext) {
                t->fd_syn_recv_ext = 1;
                t->tcp_attempt_deadline = now + 1200 * MS;
            } else {
                errno = ETIMEDOUT;
                tcp_punch_failed(c, ti, now);
                if (!t->state) return;
            }
        }
        if (rv < 0) {
            if (t->tcp_v2) {
                tcp_punch_failed(c, ti, now);
                if (!t->state) return;
            } else if (t->listen_fd < 0) {
                close_tunnel(c, ti, "TCP simultaneous connection failed");
                return;
            } else {
                op_close(t->fd);
                t->fd = -1;
            }
        }
        if (rv > 0) {
            t->state = T_HANDSHAKE;
            if (!t->server) {
                if (t->listen_fd >= 0)
                    op_close(t->listen_fd);
                t->listen_fd = -1;
            }
            /* This socket completed a dial, so it is live in both directions: say so
             * with the hello, which is what a peer adopts a parked socket on. */
            uint8_t id[8];
            op_put64(id, t->id);
            tframe(t, TUN_HELLO, id, sizeof(id));
        }
    }
    accept_punch(c, ti);
    if (t->quic) {
        if (op_buffer_size(&t->tx) && opq_pending(t->quic) < OP_QUEUE_LIMIT / 2) {
            size_t tx_n = op_buffer_size(&t->tx);
            if (opq_write(t->quic, t->tx.data + t->tx.offset, tx_n)) {
                close_tunnel(c, ti, "QUIC write queue full");
                return;
            }
            op_buffer_consume(&t->tx, tx_n);
        }
        if (opq_step(t->quic)) {
            close_tunnel(c, ti, opq_error(t->quic));
            return;
        }
        drain_quic_oversized_datagrams(c, t);
        if (opq_ready(t->quic) && fastp2p_env_enabled("FASTP2P_QUIC_MIGRATE", 1)) {
            struct sockaddr_storage cur_peer;
            op_socklen cur_len = 0;
            if (!opq_peer_endpoint(t->quic, &cur_peer, &cur_len) &&
                !op_address_equal((const struct sockaddr *)&cur_peer, cur_len,
                                  &t->peer_addr.u.sa, t->peer_addr.len) &&
                (size_t)cur_len <= sizeof(t->peer_addr.u.storage)) {
                memcpy(&t->peer_addr.u.storage, &cur_peer, (size_t)cur_len);
                t->peer_addr.len = cur_len;
                op_addr_normalize(&t->peer_addr);
                t->remote_port = op_addr_port(&t->peer_addr);
            }
        }
        /* Confirm the exact certificate the QUIC peer presented.  A direct
         * tunnel is the only case where both endpoints hold the session keys;
         * on a relay hop the QUIC peer is the relay, which forwards frames
         * without being able to open them. */
        if (t->state == T_ACTIVE && !t->cert_sent && t->keyed &&
            (t->key_acked || !t->session_owner) &&
            t->relay_link < 0 && !t->relay_wait) {
            uint8_t digest[32];
            if (!opq_peer_digest(t->quic, digest) && !tseal(c, t, TUN_CERT_BIND, digest, 32))
                t->cert_sent = 1;
        }
        {
            uint8_t dgram[4 + FP_SDWAN_MTU + 64];
            size_t dlen;
            while (t->state && t->quic &&
                   (dlen = opq_read_datagram(t->quic, dgram, sizeof(dgram))) > 0) {
                if (dlen < 4u || op_u16(dgram) != 4u || op_u16(dgram + 2) != TUN_SDWAN_IPV4)
                    continue;
                if (t->relay_link >= 0 || t->relay_wait || !fp_sdwan_active(c->sdwan) ||
                    !tunnel_ready(t))
                    continue;
                uint64_t rx_ts = mono();
                t->last_rx = rx_ts;
                t->last_payload = rx_ts;
                t->released = 0;
                sdwan_receive(c, t, dgram, dgram + 4, dlen - 4u);
            }
        }
        if (!t->state || !t->quic)
            return;
        uint8_t bytes[16384];
        size_t n;
        while ((n = opq_read(t->quic, bytes, sizeof(bytes))))
            if (op_buffer_add(&t->rx, bytes, n, OP_QUEUE_LIMIT)) {
                close_tunnel(c, ti, "peer receive queue full");
                return;
            }
        read_tunnel_frames(c, ti);
        if (!t->state || !t->quic)
            return;
        if (t->state == T_ACTIVE && !t->cert_sent && t->keyed &&
            (t->key_acked || !t->session_owner) &&
            t->relay_link < 0 && !t->relay_wait) {
            uint8_t digest[32];
            if (!opq_peer_digest(t->quic, digest) && !tseal(c, t, TUN_CERT_BIND, digest, 32))
                t->cert_sent = 1;
        }
        if ((op_buffer_size(&t->tx) && opq_pending(t->quic) < OP_QUEUE_LIMIT / 2) ||
            opq_dgram_queued(t->quic) > 0) {
            if (op_buffer_size(&t->tx) && opq_pending(t->quic) < OP_QUEUE_LIMIT / 2) {
                size_t tx_n = op_buffer_size(&t->tx);
                if (opq_write(t->quic, t->tx.data + t->tx.offset, tx_n)) {
                    close_tunnel(c, ti, "QUIC write queue full");
                    return;
                }
                op_buffer_consume(&t->tx, tx_n);
            }
            if (opq_flush_tx(t->quic)) {
                close_tunnel(c, ti, opq_error(t->quic));
                return;
            }
            drain_quic_oversized_datagrams(c, t);
            if (op_buffer_size(&t->tx) && opq_pending(t->quic) < OP_QUEUE_LIMIT / 2) {
                size_t tx_n = op_buffer_size(&t->tx);
                if (opq_write(t->quic, t->tx.data + t->tx.offset, tx_n)) {
                    close_tunnel(c, ti, "QUIC write queue full");
                    return;
                }
                op_buffer_consume(&t->tx, tx_n);
                if (opq_flush_tx(t->quic)) {
                    close_tunnel(c, ti, opq_error(t->quic));
                    return;
                }
            }
        }
    } else if ((t->state == T_HANDSHAKE || t->state == T_ACTIVE) && t->fd >= 0) {
        if (flush(t->fd, &t->tx) || read_socket(t->fd, &t->rx, OP_QUEUE_LIMIT)) {
            if (t->listen_fd < 0 || t->tcp_v2) {
                close_tunnel(c, ti, "TCP tunnel closed");
                return;
            }
            op_close(t->fd);
            t->fd = -1;
            op_buffer_clear(&t->rx);
        } else {
            read_tunnel_frames(c, ti);
            if (t->state && t->fd >= 0 && op_buffer_size(&t->tx) && flush(t->fd, &t->tx)) {
                if (t->listen_fd < 0 || t->tcp_v2) {
                    close_tunnel(c, ti, "TCP tunnel closed");
                    return;
                }
                op_close(t->fd);
                t->fd = -1;
                op_buffer_clear(&t->rx);
            }
        }
    }
    if (t->state && t->state != T_ACTIVE) {
        read_alternate(c, ti);
        if (t->state && t->state != T_ACTIVE &&
            (t->cgn_sidecar_due_at || t->cgn_quic || t->cgn_udp_sidecar_fd >= 0 ||
             (t->cgn_sidecar_state && t->cgn_sidecar_fd >= 0)))
            tick_cgn_sidecar(c, ti, now);
    }
    if (t->state == T_ACTIVE) {
        if (now >= t->last_rx && now - t->last_rx > 30 * NS) {
            close_tunnel(c, ti, "peer heartbeat timed out");
            return;
        }

        /* Three seconds, not ten: a punched socket is only kept alive by traffic,
         * and both carrier NATs drop a silent TCP mapping well before the
         * heartbeat timeout would notice. The link then looks established while
         * nothing crosses it, which is what a rule hitting its deadline after an
         * idle period is really seeing. */
        /* A rule update detached this tunnel. Ask the peer whether it still uses
         * it; only its acknowledgement makes the slot safely reclaimable. */
        if (t->detached_at && !t->released && !t->relay_wait && t->relay_link < 0 &&
            !tunnel_has_users(c, ti) &&
            (!t->release_sent || now - t->release_sent >= 2 * NS)) {
            uint8_t id[8];
            op_put64(id, t->id);
            if (!tframe(t, TUN_RELEASE, id, sizeof(id))) {
                t->release_sent = now;
                c->tunnel_dirty_tx = 1;
            }
        }
        uint64_t ka_ms = TCP_KEEPALIVE_MS;
        if (c->cgn_hint_keepalive_s >= 1u && (uint64_t)c->cgn_hint_keepalive_s * 1000ull < ka_ms) {
            ka_ms = (uint64_t)c->cgn_hint_keepalive_s * 1000ull;
            if (ka_ms < 1000ull)
                ka_ms = 1000ull;
        }
        if (now >= t->last_hb && now - t->last_hb >= ka_ms * MS) {
            if (!tframe(t, TUN_KEEPALIVE, NULL, 0))
                c->tunnel_dirty_tx = 1;
            t->last_hb = now;
            if (now >= t->last_rx && now - t->last_rx >= 15 * NS &&
                (!t->silent_logged || now - t->silent_logged >= 15 * NS)) {
                char note[96];
                snprintf(note, sizeof(note), "peer silent for %llus; keepalive sent",
                         (unsigned long long)((now - t->last_rx) / NS));
                emit(c, FASTP2P_EVENT_TUNNEL, t->id, 0, note);
                t->silent_logged = now;
            }
        }
        /* The first session push can land while the peer is still finishing its own
         * handshake, and a peer that drops it never becomes ready: the rule then
         * gives up at its deadline and abandons a tunnel that is already carrying
         * traffic, which is why a working link kept disappearing after ~20 s. Push
         * again until the rule that owns this tunnel reports the session; the
         * session and secret are the same values, so a peer that already has them
         * simply re-keys to the same state. */
        if (t->session_owner && t->relay_link < 0 &&
            now >= t->last_session_push && now - t->last_session_push >= 2 * NS) {
            int pending = 0;
            for (int i = 0; i < NA; ++i)
                if (c->apps[i].used && c->apps[i].local && c->apps[i].tunnel_index == ti &&
                    !c->apps[i].synced)
                    pending = 1;
            if (pending) {
                push_session(c, t, NULL);
                t->last_session_push = now;
            }
        }
        /* A link that stays up for a minute has proven the path: clear the
         * failure counters so a later drop retries the direct punch first. */
        if (t->active_at && now >= t->active_at && now - t->active_at >= 60 * NS) {
            for (int i = 0; i < NA; ++i)
                if (c->apps[i].used && c->apps[i].local && c->apps[i].tunnel_index == ti) {
                    c->apps[i].attempts = 0;
                    c->apps[i].lan_tried = 0;
                    c->apps[i].udp_direct_tried = 0;
                    c->apps[i].udp_reverse6_retry = 0;
                    c->apps[i].ipv4_retry = 0;
                    c->apps[i].relay_failed_count = 0;
                }
            t->active_at = 0;
        }
    }
}
static void flush_dirty_tunnels(fastp2p_client *c) {
    c->tunnel_dirty_tx = 0;
    for (int i = 0; i < NT; ++i) {
        tunnel *t = &c->tunnels[i];
        if (!t->state)
            continue;
        if (t->quic) {
            int moved = 0;
            if (op_buffer_size(&t->tx) && opq_pending(t->quic) < OP_QUEUE_LIMIT / 2) {
                size_t n = op_buffer_size(&t->tx);
                if (opq_write(t->quic, t->tx.data + t->tx.offset, n)) {
                    close_tunnel(c, i, "QUIC write queue full");
                    continue;
                }
                op_buffer_consume(&t->tx, n);
                moved = 1;
            }
            if (moved || opq_dgram_queued(t->quic) > 0) {
                if (opq_flush_tx(t->quic)) {
                    close_tunnel(c, i, opq_error(t->quic));
                    continue;
                }
                drain_quic_oversized_datagrams(c, t);
                if (op_buffer_size(&t->tx) && opq_pending(t->quic) < OP_QUEUE_LIMIT / 2) {
                    size_t n = op_buffer_size(&t->tx);
                    if (opq_write(t->quic, t->tx.data + t->tx.offset, n)) {
                        close_tunnel(c, i, "QUIC write queue full");
                        continue;
                    }
                    op_buffer_consume(&t->tx, n);
                    if (opq_flush_tx(t->quic))
                        close_tunnel(c, i, opq_error(t->quic));
                }
            }
        } else if ((t->state == T_HANDSHAKE || t->state == T_ACTIVE) && t->fd >= 0 &&
                   op_buffer_size(&t->tx)) {
            if (flush(t->fd, &t->tx)) {
                if (t->listen_fd < 0 || t->tcp_v2)
                    close_tunnel(c, i, "TCP tunnel closed");
                else {
                    op_close(t->fd);
                    t->fd = -1;
                    op_buffer_clear(&t->rx);
                }
            }
        }
    }
}
static void tick_accept(fastp2p_client *c, uint64_t now) {
    for (int k = 0; k < 8; ++k) {
        op_socket fd = -1;
        op_addr peer;
        memset(&peer, 0, sizeof(peer));
        /* A v4-only run opens only listener[0], so this loop is the old single
         * accept in that case; a v6 listener is simply never created. */
        for (int family = 0; family < OP_FAM_COUNT && fd < 0; ++family) {
            if (c->listener[family] < 0)
                continue;
            peer.len = (op_socklen)sizeof(peer.u.storage);
            fd = op_accept(c->listener[family], &peer.u.sa, &peer.len);
        }
        if (fd < 0)
            break;
        op_addr_normalize(&peer);
        note_inbound(c, &peer, "business port");
        int i;
        for (i = 0; i < NP; ++i)
            if (c->pending[i].fd < 0)
                break;
        if (i == NP)
            op_close(fd);
        else {
            c->pending[i].fd = fd;
            c->pending[i].peer = peer;
            c->pending[i].deadline = now + 3 * NS;
        }
    }
    for (int i = 0; i < NP; ++i) {
        pending *p = &c->pending[i];
        if (p->fd < 0)
            continue;
        int remove = now > p->deadline || read_socket(p->fd, &p->rx, 4096);
        uint16_t main, sub;
        uint8_t *body = NULL;
        size_t len;
        int rv = remove ? 0 : op_frame_take(&p->rx, &main, &sub, &body, &len);
        if (rv < 0)
            remove = 1;
        if (rv > 0) {
            int ti = main == 4 && sub == 2 && len == 8 ? tunnel_by_id(c, op_u64(body)) : -1;
            if (ti >= 0) {
                tunnel *t = &c->tunnels[ti];
                op_addr expected;
                int family = op_family_index(op_addr_family(&p->peer));
                /* A punch that now starts immediately would otherwise leave this
                 * gate behind and drop the initiator's direct connection: the
                 * shared listener may complete the tunnel for as long as the
                 * punch is still establishing. */
                int waiting = (t->state == T_TIME || t->state == T_TCP_CONNECT) &&
                              t->tcp_direct_port && family >= 0 && t->peer_ready[family];
                int cgn_waiting = (t->state == T_TIME || t->state == T_TCP_CONNECT) &&
                                  t->same_cgn_pool && family == OP_FAM_V4 &&
                                  cgnat_addr_v4(&p->peer) &&
                                  fastp2p_env_enabled("FASTP2P_CGN_SIDECAR", 1);
                const char *wanted = (waiting || cgn_waiting) ? t->peer_text[family] : t->ip;
                if ((waiting || cgn_waiting || t->state == T_DIRECT) && t->server &&
                    (cgn_waiting || (!op_addr_from_text(&expected, wanted, 0) &&
                                     (op_addr_equal(&expected, &p->peer) ||
                                      (t->lan && op_addr_private(&p->peer)))))) {
                    if (t->fd >= 0 && t->fd != p->fd)
                        op_close(t->fd);
                    t->fd = p->fd;
                    p->fd = -1;
                    if (tframe(t, 3, body, len))
                        close_tunnel(c, ti, "TCP handshake acknowledgement could not be queued");
                    else {
                        if (waiting || cgn_waiting)
                            emit(c, FASTP2P_EVENT_TUNNEL, t->id, 0,
                                 cgn_waiting ? "TCP peer listener accepted intra-CGNAT sidecar"
                                             : "TCP peer listener accepted connection");
                        tunnel_active(c, ti);
                        if (op_buffer_size(&p->rx))
                            op_buffer_add(&t->rx, p->rx.data + p->rx.offset, op_buffer_size(&p->rx),
                                          OP_QUEUE_LIMIT);
                    }
                }
            }
            free(body);
            remove = 1;
        }
        if (remove) {
            if (p->fd >= 0)
                op_close(p->fd);
            p->fd = -1;
            op_buffer_clear(&p->rx);
        }
    }
}
static void dispatch_udp_listener(fastp2p_client *c, int family, const op_addr *peer,
                                   const uint8_t *packet, size_t length, uint64_t now) {
    if (!length)
        return;
    if (!(packet[0] & 0x40)) {
        if (family == OP_FAM_V4 && cgnat_addr_v4(peer) && length >= 8u &&
            op_u32(packet) == (uint32_t)(length - 8u) && op_u16(packet + 4) == 4u &&
            op_u16(packet + 6) == 0u && fastp2p_env_enabled("FASTP2P_CGN_SIDECAR", 1)) {
            json_object *ping = op_json(packet + 8, length - 8u);
            uint64_t pid = op_integer(ping, "id");
            if (ping)
                json_object_put(ping);
            int ti = pid ? tunnel_by_id(c, pid) : -1;
            if (ti >= 0) {
                tunnel *t = &c->tunnels[ti];
                if (!t->server && t->transport == FASTP2P_TRANSPORT_QUIC && t->same_cgn_pool &&
                    t->state && t->state != T_ACTIVE && !t->cgn_quic && t->cgn_udp_sidecar_fd < 0) {
                    op_addr_text(peer, t->peer_cgn_wan_ip, sizeof(t->peer_cgn_wan_ip));
                    t->peer_cgn_wan_port = op_addr_port(peer);
                    if (!t->cgn_sidecar_due_at)
                        t->cgn_sidecar_due_at = (t->punch_started ? t->punch_started : now) + 50 * MS;
                }
            }
        }
        return;
    }
    uint8_t id[OPQ_DIRECT_ID_LEN];
    int initial = opq_initial_tunnel_id(packet, length, id);
    /* Each dial uses its own UDP source socket. The receiving side owns the
     * shared listener and dispatches established connections by source tuple. */
    for (int i = 0; i < NT; ++i) {
        tunnel *t = &c->tunnels[i];
        if (t->cgn_quic && t->server && t->cgn_udp_sidecar_fd < 0 && family == OP_FAM_V4) {
            struct sockaddr_storage sq_peer;
            op_socklen sq_len = 0;
            if (!opq_peer_endpoint(t->cgn_quic, &sq_peer, &sq_len) &&
                op_address_equal((const struct sockaddr *)&sq_peer, sq_len,
                                 &peer->u.sa, peer->len)) {
                if ((!initial || op_u64(id) == t->id) && opq_receive(t->cgn_quic, packet, length))
                    close_cgn_sidecar(t);
                return;
            }
        }
        if (!t->quic || !t->server || !t->udp_direct_port || t->family != family ||
            !op_address_equal(&t->peer_addr.u.sa, t->peer_addr.len, &peer->u.sa, peer->len))
            continue;
        if ((!initial || op_u64(id) == t->id) && opq_receive(t->quic, packet, length))
            close_tunnel(c, i, opq_error(t->quic));
        return;
    }
    if (!initial && fastp2p_env_enabled("FASTP2P_QUIC_MIGRATE", 1)) {
        for (int i = 0; i < NT; ++i) {
            tunnel *t = &c->tunnels[i];
            if (!t->quic || !t->server || !t->udp_direct_port || t->family != family ||
                !opq_ready(t->quic) || !opq_matches_dcid(t->quic, packet, length))
                continue;
            if (opq_receive_from(t->quic, packet, length, &peer->u.sa, peer->len)) {
                close_tunnel(c, i, opq_error(t->quic));
                return;
            }
            struct sockaddr_storage cur_peer;
            op_socklen cur_len = 0;
            if (!opq_peer_endpoint(t->quic, &cur_peer, &cur_len) &&
                op_address_equal((const struct sockaddr *)&cur_peer, cur_len, &peer->u.sa, peer->len)) {
                op_addr_copy(&t->peer_addr, peer);
                t->remote_port = op_addr_port(peer);
            }
            return;
        }
    }
    if (!initial)
        return;
    int index = tunnel_by_id(c, op_u64(id));
    if (index < 0)
        return;
    tunnel *t = &c->tunnels[index];
    if (family == OP_FAM_V4 && cgnat_addr_v4(peer) && t->server &&
        t->transport == FASTP2P_TRANSPORT_QUIC && t->same_cgn_pool &&
        t->state && t->state != T_ACTIVE && !t->cgn_quic &&
        fastp2p_env_enabled("FASTP2P_CGN_SIDECAR", 1)) {
        if (t->cgn_udp_sidecar_fd >= 0) {
            op_close(t->cgn_udp_sidecar_fd);
            t->cgn_udp_sidecar_fd = -1;
        }
        opq *sq = opq_accept_listener(c->udp_listener[family], &peer->u.sa, peer->len);
        if (sq) {
            if (opq_receive(sq, packet, length))
                opq_free(sq);
            else
                t->cgn_quic = sq;
        }
        return;
    }
    op_addr expected;
    if (t->state != T_UDP_DIRECT || !t->server || !t->peer_ready[family] || now >= t->deadline ||
        (t->initiator && t->udp_reverse6_retry && family != OP_FAM_V6) ||
        op_addr_from_text(&expected, t->peer_text[family], 0) ||
        (!op_addr_equal(&expected, peer) && !(t->lan && op_addr_private(peer))))
        return;
    opq *q = opq_accept_listener(c->udp_listener[family], &peer->u.sa, peer->len);
    if (!q)
        return;
    if (opq_receive(q, packet, length)) {
        opq_free(q);
        return;
    }
    probe_socket_close(t);
    if (t->fd >= 0)
        op_close(t->fd);
    if (!c->stopping && c->ws && c->public_port && c->listener[OP_FAM_V4] >= 0) {
        if (c->udp_listener[OP_FAM_V4] < 0)
            c->udp_listener[OP_FAM_V4] = socket_bound(1, NULL, c->public_port, BIND_PEER_LISTENER);
        if (family_wanted(c, OP_FAM_V6) && c->udp_listener[OP_FAM_V6] < 0)
            c->udp_listener[OP_FAM_V6] = socket_bound(1, "::", c->public_port, BIND_PEER_LISTENER);
    }
    t->fd = -1;
    t->quic = q;
    t->family = family;
    t->remote_port = op_addr_port(peer);
    op_addr_copy(&t->peer_addr, peer);
    t->state = T_QUIC;
}
static void tick_port_mapping(fastp2p_client *c) {
    /* AutoPortMapping can change at runtime through a pushed configuration, so the
     * worker is started and stopped here as well as in start(). A stop joins that
     * thread, which must not happen inside the configuration callback, so the callback
     * only sets the flag and this loop does the work. */
    if (c->auto_port_mapping && !c->port_mapping && !c->validate_only &&
        (c->listener[OP_FAM_V4] >= 0 || c->udp_listener[OP_FAM_V4] >= 0)) {
        c->port_mapping = fp_port_mapping_start(c->listener[OP_FAM_V4] >= 0 ? c->public_port : 0,
                                                c->udp_listener[OP_FAM_V4] >= 0 ? c->public_port : 0);
        if (c->port_mapping && c->udp_listener[OP_FAM_V4] >= 0)
            c->port_mapping_wait_until = mono() + 4 * NS;
    } else if (!c->auto_port_mapping && c->port_mapping) {
        fp_port_mapping_stop(c->port_mapping);
        c->port_mapping = NULL;
        c->mapped_listener = (fp_mapped_ports){0};
        c->port_mapping_wait_until = 0;
        emit(c, FASTP2P_EVENT_TUNNEL, 0, 0, "router port mapping stopped by configuration");
    }
    if (!c->port_mapping)
        return;
    fp_mapped_ports previous = c->mapped_listener;
    c->mapped_listener = fp_port_mapping_read(c->port_mapping);
    if (previous.udp != c->mapped_listener.udp || previous.tcp != c->mapped_listener.tcp) {
        char message[125];
        snprintf(message, sizeof(message), "Router port mapping for local port %u: TCP %u, UDP %u",
                 (unsigned)c->public_port, (unsigned)c->mapped_listener.tcp, (unsigned)c->mapped_listener.udp);
        emit(c, FASTP2P_EVENT_TUNNEL, 0, 0, message);
    }
    if (c->ws_connected && c->login_ok &&
        (previous.tcp != c->mapped_listener.tcp || previous.udp != c->mapped_listener.udp ||
         previous.tcp_wan != c->mapped_listener.tcp_wan || previous.udp_wan != c->mapped_listener.udp_wan))
        report_nat(c);
}

static void tick_udp_listeners(fastp2p_client *c, uint64_t now) {
    uint8_t packet[65536];
    for (int family = 0; family < OP_FAM_COUNT; ++family) {
        if (c->udp_listener[family] < 0)
            continue;
        for (int i = 0; i < 64; ++i) {
            op_addr peer = {0};
            peer.len = (op_socklen)sizeof(peer.u.storage);
            op_ssize length = op_recvfrom(c->udp_listener[family], packet, sizeof(packet),
                                          MSG_DONTWAIT, &peer.u.sa, &peer.len);
            if (length < 0)
                break;
            op_addr_normalize(&peer);
            /* The probe borrows this socket when a listener owns public_port,
             * so its replies arrive here: hand them over before the punch
             * dispatcher treats them as an unknown datagram and drops them. */
            if (family == OP_FAM_V4 && c->stun.phase && c->stun.shared &&
                nat_stun_input(c, packet, (size_t)length, &peer, now))
                continue;
            /* The mapping ladder borrows the same socket when a listener owns the
             * peer port, so its answers arrive here too. Each handler validates its
             * own expectation (peer address, transaction or probe phase), so trying
             * both in order cannot steal the other's datagram. */
            if (c->nat[family].fd >= 0 && c->nat[family].shared &&
                nat_discovery_reply(c, family, packet, (size_t)length, &peer, now))
                continue;
            dispatch_udp_listener(c, family, &peer, packet, (size_t)length, now);
        }
    }
}
static void tick_overlays(fastp2p_client *c, uint64_t now) {
    for (int i = 0; i < NO; ++i) {
        overlay *o = &c->overlays[i];
        if (!o->used)
            continue;
        if (o->socks_state && o->socks_state != S_STREAM && o->socks_state != S_FLOW)
            continue;
        if (c->tunnels[o->tunnel_index].state != T_ACTIVE ||
            ((!o->connected || o->waiting || o->peer_closed) && now > o->deadline) ||
            ((o->read_eof || o->peer_eof) && now >= o->activity && now - o->activity > 300 * NS) ||
            (o->udp && now >= o->activity && now - o->activity > 300 * NS)) {
            close_overlay(c, i, 1);
            continue;
        }
        if (!o->connected) {
            int rv = connect_ready(o->fd);
            if (rv < 0) {
                overlay_ack(c, i, 5);
                close_overlay(c, i, 1);
                continue;
            }
            if (!rv)
                continue;
            o->connected = 1;
            overlay_ack(c, i, 0);
        }
        if (o->waiting)
            continue;
        if (o->socks_state == S_STREAM && op_buffer_size(&o->socks_rx)) {
            size_t length = op_buffer_size(&o->socks_rx);
            if (length > 4096)
                length = 4096;
            if (overlay_data(c, i, o->socks_rx.data + o->socks_rx.offset, length)) {
                close_overlay(c, i, 1);
                continue;
            }
            op_buffer_consume(&o->socks_rx, length);
            if (op_buffer_size(&o->socks_rx))
                continue;
            op_buffer_clear(&o->socks_rx);
        }
        while (op_buffer_size(&o->early) >= 2) {
            size_t len = op_u16(o->early.data + o->early.offset);
            if (op_buffer_size(&o->early) < len + 2 ||
                overlay_data(c, i, o->early.data + o->early.offset + 2, len)) {
                close_overlay(c, i, 1);
                break;
            }
            op_buffer_consume(&o->early, len + 2);
        }
        if (!o->used)
            continue;
        if (o->local_udp)
            continue;
        if (!o->udp && flush(o->fd, &o->tx)) {
            close_overlay(c, i, 1);
            continue;
        }
        if (o->peer_closed) {
            if (!op_buffer_size(&o->tx))
                close_overlay(c, i, 0);
            continue;
        }
        if (o->peer_eof && !op_buffer_size(&o->tx) && !o->write_shutdown) {
            if (op_shutdown_write(o->fd)) { close_overlay(c, i, 1); continue; }
            o->write_shutdown = 1;
        }
        if (o->read_eof) {
            if (o->write_shutdown) close_overlay(c, i, 0);
            continue;
        }
        tunnel *t = &c->tunnels[o->tunnel_index];
        if (op_buffer_size(&t->tx) > OP_QUEUE_LIMIT / 2 ||
            (t->quic && opq_pending(t->quic) > OP_QUEUE_LIMIT / 2))
            continue;
        for (int k = 0; k < 8; ++k) {
            uint8_t data[4096];
            op_ssize n = op_recv(o->fd, data, sizeof(data),
                                 MSG_DONTWAIT | (o->udp ? OP_MSG_TRUNC : 0));
            if (n > (op_ssize)sizeof(data) || (n < 0 && errno == EMSGSIZE)) {
                /* Forwarding a truncated datagram would corrupt it silently. */
                continue;
            }
            if (n > 0 || (n == 0 && o->udp)) {
                if (overlay_data(c, i, data, (size_t)n)) {
                    close_overlay(c, i, 1);
                    break;
                }
            } else if (!n) {
                o->read_eof = 1;
                o->activity = now;
                json_object *eof = json_object_new_object();
                op_ju(eof, "id", o->id); op_ju(eof, "writeEOF", 1);
                int failed = tjson_sealed(c, t, TUN_CLOSE, eof);
                json_object_put(eof);
                if (failed) close_overlay(c, i, 1);
                break;
            } else if (errno == EINTR)
                continue;
            else if (errno == EAGAIN || errno == EWOULDBLOCK)
                break;
            else {
                close_overlay(c, i, 1);
                break;
            }
        }
    }
}
static void tick_apps(fastp2p_client *c, uint64_t now) {
    for (int i = 0; i < NA; ++i) {
        app *a = &c->apps[i];
        if (!a->used || !a->local)
            continue;
        if (a->relay_requested && a->link_deadline && now > a->link_deadline) {
            a->relay_requested = 0;
            a->link_deadline = 0;
            a->retry = now;
        }
        if (a->socks) {
            for (int k = 0; k < 4; ++k) {
                op_addr from;
                memset(&from, 0, sizeof(from));
                from.len = (op_socklen)sizeof(from.u.storage);
                op_socket fd = op_accept(a->fd, &from.u.sa, &from.len);
                if (fd < 0)
                    break;
                op_addr_normalize(&from);
                int oi = overlay_slot(c);
                if (oi < 0) {
                    op_close(fd);
                    break;
                }
                overlay *o = &c->overlays[oi];
                o->fd = fd;
                o->connected = 1;
                o->id = random_id();
                o->app_index = i;
                o->source = from;
                o->socks_state = S_HANDSHAKE;
                o->socks.state = SOCKS_GREETING;
                o->deadline = now + 10 * NS;
            }
        }
        /* A link that never finishes its session is not usable: retire it so the
         * retry ladder can move on (and eventually escalate to a relay). A link
         * whose transport is already active is a different case: the punched
         * socket is carrying the peer's traffic, and dropping it at this deadline
         * is what the peer sees as a heartbeat timeout. Give the session exchange
         * more time instead, and let the tunnel's own heartbeat decide when it is
         * really gone. */
        if (a->tunnel_index >= 0 && !a->synced && a->link_deadline && now > a->link_deadline) {
            int index = a->tunnel_index;
            if (c->tunnels[index].state == T_ACTIVE) {
                a->link_deadline = now + 20 * NS;
                bind_pending_key(c, index);
            } else {
                a->link_deadline = 0;
                a->tunnel_index = -1;
                a->retry = now;
                if (c->tunnels[index].state)
                    close_tunnel(c, index, "link did not become ready");
            }
        }
        if (a->tunnel_index < 0 && now >= a->retry && c->state == FASTP2P_ONLINE) {
            uint64_t next_retry = now + 2 * NS;
            int ti = active_rule_tunnel(c, a);
            if (ti >= 0) {
                a->tunnel_index = ti;
                a->link_deadline = mono() + 20 * NS;
                session_ready(c, ti);
            } else if (a->relay_requested ||
                       (a->transport == FASTP2P_TRANSPORT_QUIC && now < c->port_mapping_wait_until &&
                        !c->mapped_listener.udp && !a->attempts && !a->relay_node[0] && !c->force_relay)) {
                /* Let the router respond before choosing the first direct QUIC path. */
            } else {
                int in_progress = 0;
                for (int k = 0; k < NA; ++k)
                    if (!a->no_relay && !a->relay_node[0] && k != i && c->apps[k].used &&
                        c->apps[k].local && c->apps[k].relay_requested &&
                        c->apps[k].transport == a->transport && !strcmp(c->apps[k].peer, a->peer))
                        in_progress = 1;
                for (int k = 0; k < NT; ++k)
                    if (c->tunnels[k].state && tunnel_matches_rule(&c->tunnels[k], a))
                        in_progress = 1;
                if (!in_progress) {
                    if (c->ws && c->ws_connected && !c->force_relay && !a->attempts &&
                        !a->udp_reverse6_retry && !a->lan_tried &&
                        !a->peer_observed_ipv4 && !a->peer_lan[0] && !a->peer_lan6[0]) {
                        if (!a->peer_lookup_state) {
                            json_object *ask = json_object_new_object();
                            op_js(ask, "peerNode", a->peer);
                            ws_json(c, 7, 0, ask);
                            json_object_put(ask);
                            a->peer_lookup_state = 1;
                            a->peer_lookup_deadline = now + 200 * MS;
                            next_retry = now + 20 * MS;
                            a->retry = next_retry;
                            continue;
                        }
                        if (a->peer_lookup_state == 1 && now < a->peer_lookup_deadline) {
                            next_retry = now + 20 * MS;
                            a->retry = next_retry;
                            continue;
                        }
                        a->peer_lookup_state = 2;
                    }
                    int lan_kind = !a->udp_reverse6_retry && !a->lan_tried && !c->force_relay
                                       ? lan_punch_possible(c, a)
                                       : LAN_NONE;
                    if (lan_kind) {
                        ti = app_tunnel(c, a, a->peer, a->transport);
                        if (ti >= 0) {
                            c->tunnels[ti].lan = 1;
                            c->tunnels[ti].lan_cross_subnet = (lan_kind == LAN_CROSS_SUBNET);
                            a->lan_tried = 1;
                            start_punch(c, ti);
                        }
                    } else if ((a->no_relay || (a->relay_cooldown_until && now < a->relay_cooldown_until &&
                                                !a->relay_node[0])) &&
                               a->attempts >= PUBLIC_PUNCH_ROUNDS && !c->force_relay) {
                        /* The operator disabled the relay for this rule (or the gateway had
                         * no relay available and is in cooldown). Restart the direct rounds
                         * instead of stalling in a 2-second relay request loop. */
                        emit(c, FASTP2P_EVENT_TUNNEL, a->id, 0,
                             a->no_relay
                                 ? "direct attempts exhausted; the relay is disabled for this rule, retrying direct"
                                 : "direct attempts exhausted during relay cooldown; retrying direct");
                        a->attempts = 0;
                        a->udp_direct_tried = 0;
                        a->udp_reverse6_retry = 0;
                        a->ipv4_retry = 0;
                        a->sdwan_tcp_fallback = 1;
                        next_retry = now + 5 * NS;
                    } else if ((a->relay_node[0] && !a->no_relay) || a->attempts >= PUBLIC_PUNCH_ROUNDS ||
                               c->force_relay) {
                        /* Direct attempts may already have sealed certificate
                         * frames. Never restart counters with that same key. */
                        a->session = random_id();
                        fp_random(a->secret, sizeof(a->secret));
                        a->has_session = 1;
                        a->link_deadline = now + 20 * NS;
                        if (a->relay_node[0] && !a->no_relay) {
                            /* The rule named its relay, so skip the offer and
                             * punch that node directly. */
                            int relay_index = relay_tunnel(c, a, a->relay_node, a->peer, 1);
                            if (relay_index >= 0)
                                start_punch(c, relay_index);
                        } else {
                            for (int k = 0; k < a->relay_failed_count;) {
                                if (now >= a->relay_failed[k].until)
                                    a->relay_failed[k] = a->relay_failed[--a->relay_failed_count];
                                else
                                    ++k;
                            }
                            int pre_ok = !a->no_relay && a->pre_relay[0] && valid_node(a->pre_relay) &&
                                         fastp2p_env_enabled("FASTP2P_PRE_RELAY", 1);
                            if (pre_ok) {
                                for (int k = 0; k < a->relay_failed_count; ++k)
                                    if (!strcmp(a->relay_failed[k].node, a->pre_relay)) {
                                        pre_ok = 0;
                                        break;
                                    }
                            }
                            if (pre_ok) {
                                char chosen_relay[32];
                                copy_string(chosen_relay, sizeof(chosen_relay), a->pre_relay);
                                a->pre_relay[0] = 0; /* consume ticket once; retry asks 5/0 if needed */
                                int relay_index = relay_tunnel(c, a, chosen_relay, a->peer, 1);
                                if (relay_index >= 0) {
                                    a->tunnel_index = relay_index;
                                    a->relay_wanted = 0;
                                    char rmsg[160];
                                    snprintf(rmsg, sizeof(rmsg),
                                             "0-RTT preRelay activated after direct rounds (relay %s, peer %s)",
                                             chosen_relay, a->peer);
                                    emit(c, FASTP2P_EVENT_TUNNEL, a->id, 0, rmsg);
                                    start_punch(c, relay_index);
                                }
                            } else {
                                a->relay_requested = 1;
                                char relay_message[160];
                                snprintf(relay_message, sizeof(relay_message),
                                         "relay requested from the gateway after a failed direct attempt (peer %s, protocol %s)",
                                         a->peer, a->transport == FASTP2P_TRANSPORT_TCP ? "tcp" : "quic");
                                emit(c, FASTP2P_EVENT_TUNNEL, 0, 0, relay_message);
                                json_object *j = json_object_new_object();
                                op_js(j, "peerNode", a->peer);
                                op_js(j, "underlayProtocol", a->transport == FASTP2P_TRANSPORT_TCP ? "tcp" : "quic");
                                if (a->relay_failed_count) {
                                    json_object *skip = json_object_new_array();
                                    for (int k = 0; k < a->relay_failed_count; ++k)
                                        json_object_array_add(skip, json_object_new_string(a->relay_failed[k].node));
                                    json_object_object_add(j, "exclude", skip);
                                }
                                if (a->no_relay) {
                                    emit(c, FASTP2P_EVENT_ERROR, 0, FASTP2P_EIO,
                                         "relay disabled for this rule; staying direct");
                                    a->relay_requested = 0;
                                    a->attempts = 0;
                                    a->sdwan_tcp_fallback = 1;
                                } else {
                                    ws_json(c, 5, 0, j);
                                }
                                json_object_put(j);
                            }
                        }
                    } else if (a->punch_since && now - a->punch_since >= 60 * NS) {
                        /* A full minute of direct attempts without a tunnel: pause
                         * briefly instead of hammering a mapping that never answers,
                         * then start the next minute with a freshly measured one. */
                        emit(c, FASTP2P_EVENT_TUNNEL, a->id, 0,
                             "direct attempts for a minute without a tunnel; pausing 10 s");
                        a->punch_since = now;
                        next_retry = now + 10 * NS;
                        for (int m = 0; m < NA; ++m) {
                            if (m == i || !c->apps[m].used || !c->apps[m].local ||
                                strcmp(c->apps[m].peer, a->peer))
                                continue;
                            c->apps[m].punch_since = now;
                            if (c->apps[m].retry < next_retry)
                                c->apps[m].retry = next_retry;
                        }
                    } else {
                        if (!a->punch_since)
                            a->punch_since = now;
                        int dial_transport = a->transport;
                        int tcp_stable_ok = (c->tcp_nat.family[OP_FAM_V4].type == FP_NAT_STABLE ||
                                             (tcp_nat_level(c) > 0 && tcp_nat_level(c) <= 3));
                        int tcp_any_ok = (tcp_stable_ok ||
                                          c->tcp_nat.family[OP_FAM_V4].type != FP_NAT_UNKNOWN ||
                                          c->tcp_nat.family[OP_FAM_V6].type != FP_NAT_UNKNOWN ||
                                          tcp_nat_level(c) > 0);
                        if (a->sdwan && a->transport == FASTP2P_TRANSPORT_QUIC &&
                            !a->ipv4_retry && !a->udp_reverse6_retry &&
                            ((a->attempts == 2 && tcp_stable_ok) ||
                             (a->sdwan_tcp_fallback && tcp_any_ok)) &&
                            fastp2p_env_enabled("FASTP2P_SDWAN_TCP_FALLBACK", 1)) {
                            dial_transport = FASTP2P_TRANSPORT_TCP;
                            a->sdwan_tcp_fallback = 0;
                            emit(c, FASTP2P_EVENT_TUNNEL, a->id, 0,
                                 "QUIC direct rounds timed out; trying TCP hole punching for SD-WAN");
                        }
                        ti = app_tunnel(c, a, a->peer, dial_transport);
                        if (ti >= 0) {
                            ++a->attempts;
                            c->tunnels[ti].ipv4_only = a->ipv4_retry;
                            start_punch(c, ti);
                        }
                    }
                }
            }
            a->retry = next_retry;
        }
        if (a->tunnel_index < 0 || !a->synced ||
            !tunnel_ready(&c->tunnels[a->tunnel_index]) || now < a->ready_at)
            continue;
        if (a->socks || a->sdwan)
            continue;
        if (!a->udp) {
            for (int k = 0; k < 4; ++k) {
                op_socket fd = op_accept(a->fd, NULL, NULL);
                if (fd < 0)
                    break;
                int oi = overlay_slot(c);
                if (oi < 0) {
                    op_close(fd);
                    break;
                }
                overlay *o = &c->overlays[oi];
                o->fd = fd;
                o->id = random_id();
                o->app_index = i;
                o->tunnel_index = a->tunnel_index;
                o->connected = 1;
                request_overlay(c, oi);
            }
        } else {
            for (int k = 0; k < 8; ++k) {
                uint8_t data[4097];
                op_addr from;
                memset(&from, 0, sizeof(from));
                from.len = (op_socklen)sizeof(from.u.storage);
                op_ssize n = op_recvfrom(a->fd, data, sizeof(data), MSG_DONTWAIT | OP_MSG_TRUNC,
                                         &from.u.sa, &from.len);
                if (n < 0)
                    break;
                op_addr_normalize(&from);
                if (n > 4096) {
                    emit(c, FASTP2P_EVENT_ERROR, a->id, FASTP2P_ELIMIT,
                         "UDP application datagram exceeds 4096 bytes");
                    continue;
                }
                int oi = -1;
                for (int q = 0; q < NO; ++q)
                    if (c->overlays[q].used && c->overlays[q].local_udp &&
                        c->overlays[q].app_index == i &&
                        op_addr_equal(&c->overlays[q].source, &from) &&
                        op_addr_port(&c->overlays[q].source) == op_addr_port(&from)) {
                        oi = q;
                        break;
                    }
                if (oi < 0) {
                    oi = overlay_slot(c);
                    if (oi < 0)
                        break;
                    overlay *o = &c->overlays[oi];
                    o->fd = a->fd;
                    o->local_udp = o->udp = o->connected = 1;
                    o->source = from;
                    o->id = random_id();
                    o->app_index = i;
                    o->tunnel_index = a->tunnel_index;
                    request_overlay(c, oi);
                }
                overlay *o = &c->overlays[oi];
                if (o->waiting) {
                    uint8_t packet[4098];
                    op_put16(packet, (uint16_t)n);
                    memcpy(packet + 2, data, (size_t)n);
                    if (op_buffer_add(&o->early, packet, (size_t)n + 2, 65536))
                        close_overlay(c, oi, 1);
                } else if (overlay_data(c, oi, data, (size_t)n))
                    close_overlay(c, oi, 1);
            }
        }
    }
}
/* SPEC: the family bitmap and the parallel v6 levels ride on both the
 * registration frame (6/0) and the refresh frame (6/9). IPv4 fields keep their
 * historical names and values; a v4-only run reports families=1 and the v6
 * slots stay at their sentinel values, exactly as an old client read them. */
static void report_families(const fastp2p_client *c, json_object *j) {
    op_ju(j, "families", (uint64_t)c->families_wanted);
    if (family_wanted(c, OP_FAM_V4) &&
        strcmp(c->ip[OP_FAM_V4], "0.0.0.0") && address_of_family(c->ip[OP_FAM_V4], OP_FAM_V4))
        op_js(j, "IPv4", c->ip[OP_FAM_V4]);
    /* "Wanted" is a configuration answer; the report has to say whether this path can
     * still carry IPv6 *now*. A phone that leaves mobile data for a Wi-Fi without IPv6
     * kept publishing the mobile address it learned minutes ago, so the gateway showed
     * an IPv6 endpoint that no packet could reach. */
    char v6_source[OP_ADDR_TEXT];
    int v6_live = 0;
    if (family_wanted(c, OP_FAM_V6) && c->ip[OP_FAM_V6][0] && c->gateway_addr[OP_FAM_V6].len)
        v6_live = local_family_routable(&c->gateway_addr[OP_FAM_V6], OP_FAM_V6, v6_source);
    op_ju(j, "hasIPv6", v6_live ? 1 : 0);
    if (v6_live)
        op_js(j, "IPv6", c->ip[OP_FAM_V6]);
    op_ju(j, "udpNatType6", (uint64_t)c->nat[OP_FAM_V6].type);
    op_ju(j, "tcpNatType6", c->tcp_nat.family[OP_FAM_V6].type);
    op_ju(j, "tcpNatSamples6", c->tcp_nat.family[OP_FAM_V6].samples);
    op_ju(j, "tcpNatDestinationIPs6", c->tcp_nat.family[OP_FAM_V6].destinations);
}
static void report_nat_subclasses(const fastp2p_client *c, json_object *j) {
    const fp_tcp_family *cat = &c->tcp_nat.family[OP_FAM_V4];
    if (cat->samples >= 2 && cat->type == FP_NAT_DEPENDENT) {
        op_ju(j, "tcpAddrDep", cat->addr_only_dep ? 1 : 0);
        if (cat->addr_only_dep && cat->samples >= 3) {
            int step_ok = c->tcp_cached_step != 0 || tcp_catalog_inferred_step(cat) != 0;
            op_ju(j, "tcpStepKnown", step_ok ? 1 : 0);
        }
    }
    if (c->nat[OP_FAM_V4].udp_addr_only >= 0)
        op_ju(j, "udpAddrOnly", (uint64_t)c->nat[OP_FAM_V4].udp_addr_only);
    {
        uint16_t rep_pba_size = 0;
        if (cat->samples >= 4) {
            uint16_t ports[FP_TCP_PROBE_MAX];
            size_t n = 0;
            for (unsigned i = 0; i < cat->samples && i < FP_TCP_PROBE_MAX; ++i)
                if (cat->mapped[i].len)
                    append_sample_port(ports, &n, FP_TCP_PROBE_MAX, op_addr_port(&cat->mapped[i]));
            fp_tcp_port_model model;
            if (n >= 4 && fp_tcp_classify_ports(ports, n, 0, &model) == 0 &&
                model.kind == FP_TCP_MAP_PBA_BLOCK && model.block_size > 0)
                rep_pba_size = model.block_size;
        }
        if (!rep_pba_size && c->ip[OP_FAM_V4][0] && !c->udp_dest_hashed) {
            uint16_t elo = 0, ehi = 0;
            int wwide = 0;
            if (tcp_pba_env_bounds(c, c->ip[OP_FAM_V4], c->nat[OP_FAM_V4].port, &elo, &ehi) ||
                udp_witness_pba_bounds(c, c->ip[OP_FAM_V4], c->nat[OP_FAM_V4].port, &elo, &ehi, &wwide))
                rep_pba_size = (uint16_t)(ehi - elo + 1u);
        }
        if (rep_pba_size > 0)
            op_ju(j, "pbaSize", rep_pba_size);
    }
    if (c->own_init_ttl > 0u) {
        op_ju(j, "initTtl", c->own_init_ttl);
        op_ju(j, "e2eHops", c->own_e2e_hops);
    }
    if (c->near_nat_rtt_count >= 3u && c->near_nat_rtt_min_ms > 0u)
        op_ju(j, "nearNatRttMs", c->near_nat_rtt_min_ms);
}
static int addr_text_set(const char *text);
static int local_is_public(const char *text);
#define PORT_TELEMETRY_MAX 24u
static void push_port_sample(json_object *arr, const char *proto, uint16_t local_port,
                             const op_addr *dst, uint16_t dst_port_override,
                             const op_addr *ext, uint16_t ext_port_override, uint64_t dt_ms) {
    if (!arr || (unsigned)json_object_array_length(arr) >= PORT_TELEMETRY_MAX ||
        !dst || !dst->len || op_addr_family(dst) != AF_INET ||
        !ext || !ext->len || op_addr_family(ext) != AF_INET)
        return;
    uint16_t dport = dst_port_override ? dst_port_override : op_addr_port(dst);
    uint16_t eport = ext_port_override ? ext_port_override : op_addr_port(ext);
    if (!dport || !eport)
        return;
    char dip[OP_ADDR_TEXT] = "", eip[OP_ADDR_TEXT] = "";
    op_addr_text(dst, dip, sizeof(dip));
    op_addr_text(ext, eip, sizeof(eip));
    if (!dip[0] || !local_is_public(eip))
        return;
    if (dt_ms > 60000ULL)
        dt_ms = 60000ULL;
    json_object *row = json_object_new_array();
    if (!row)
        return;
    json_object_array_add(row, json_object_new_string(proto));
    json_object_array_add(row, json_object_new_int64((int64_t)local_port));
    json_object_array_add(row, json_object_new_string(dip));
    json_object_array_add(row, json_object_new_int64((int64_t)dport));
    json_object_array_add(row, json_object_new_string(eip));
    json_object_array_add(row, json_object_new_int64((int64_t)eport));
    json_object_array_add(row, json_object_new_int64((int64_t)dt_ms));
    json_object_array_add(arr, row);
}
static void attach_port_telemetry(const fastp2p_client *c, json_object *j,
                                  uint64_t *tcp_gen_out, uint64_t *udp_gen_out) {
    const fp_tcp_family *cat = &c->tcp_nat.family[OP_FAM_V4];
    const nat_discovery *nd = &c->nat[OP_FAM_V4];
    uint64_t tcp_gen = cat->measured_at;
    uint64_t udp_gen = c->udp_pool_witness_at > nd->measured_at
                           ? c->udp_pool_witness_at
                           : nd->measured_at;
    *tcp_gen_out = tcp_gen;
    *udp_gen_out = udp_gen;
    int need_tcp = tcp_gen > c->last_tcp_telemetry_at;
    int need_udp = udp_gen > c->last_udp_telemetry_at;
    if (!need_tcp && !need_udp)
        return;
    json_object *arr = json_object_new_array();
    if (!arr)
        return;
    if (need_tcp && cat->samples > 0) {
        uint64_t t0 = cat->sample_at[0];
        for (unsigned i = 0; i < cat->samples && i < FP_TCP_PROBE_MAX; ++i) {
            uint64_t dt = (t0 && cat->sample_at[i] >= t0) ? (cat->sample_at[i] - t0) / MS : 0;
            push_port_sample(arr, "T", cat->local_ports[i], &cat->target_used[i], 0,
                             &cat->mapped[i], 0, dt);
        }
    }
    if (need_udp) {
        if (nd->observed.len && c->gateway_addr[OP_FAM_V4].len) {
            if (nd->port)
                push_port_sample(arr, "U", nd->local_port, &c->gateway_addr[OP_FAM_V4], 27180,
                                 &nd->observed, nd->port, 0);
            if (nd->second)
                push_port_sample(arr, "U", nd->local_port, &c->gateway_addr[OP_FAM_V4], 27181,
                                 &nd->observed, nd->second, 0);
            if (nd->port2)
                push_port_sample(arr, "U", nd->local_port2, &c->gateway_addr[OP_FAM_V4], 27180,
                                 &nd->observed, nd->port2, 0);
            if (nd->dep_port && nd->addr_dep == 0 && nd->dep_addr.len)
                push_port_sample(arr, "U", nd->local_port, &nd->dep_addr, 0,
                                 &nd->observed, nd->dep_port, 0);
        }
        for (unsigned i = 0; i < c->udp_pool_witness_count && i < FP_TCP_PROBE_MAX; ++i)
            push_port_sample(arr, "U", c->udp_pool_witness_local_port,
                             &c->udp_pool_witnesses[i], 0,
                             &c->udp_pool_witness_mapped[i], 0, 0);
    }
    if (json_object_array_length(arr) > 0)
        json_object_object_add(j, "portSamples", arr);
    else
        json_object_put(arr);
}
static void report_client(fastp2p_client *c) {
    json_object *j = json_object_new_object();
    char lan_buf[OP_ADDR_TEXT] = "";
    const char *lan_v4 = primary_lan_ipv4(c, lan_buf);
    op_js(j, "os", FASTP2P_PLATFORM_OS);
    op_js(j, "hostname", c->hostname);
    op_js(j, "version", WIRE_VERSION);
    op_js(j, "lanIP", lan_v4);
    op_ju(j, "publicIPPort", c->public_port);
    op_ju(j, "publicUDP", has_udp_listener(c));
    report_port_mapping(c, j);
    op_ju(j, "configPush", c->config_handler != NULL);
#ifdef __linux__
    op_ju(j, "sdwanPush", c->config_handler != NULL);
    op_ju(j, "sdwanTopology", c->config_handler != NULL);
#elif defined(_WIN32) || defined(__APPLE__)
    if (!c->sdwan_capable_cache)
        c->sdwan_capable_cache = !fp_sdwan_check_capability() ? 1 : -1;
    int sdwan_supported = c->config_handler && c->sdwan_capable_cache > 0;
    op_ju(j, "sdwanPush", sdwan_supported);
    op_ju(j, "sdwanTopology", sdwan_supported);
#endif
    op_ju(j, "restart", c->restart_handler != NULL);
    op_ju(j, "udpNatType", (uint64_t)c->nat[OP_FAM_V4].type);
    op_ju(j, "tcpNatType", c->tcp_nat.family[OP_FAM_V4].type);
    op_ju(j, "tcpNatSamples", c->tcp_nat.family[OP_FAM_V4].samples);
    op_ju(j, "tcpNatDestinationIPs", c->tcp_nat.family[OP_FAM_V4].destinations);
    op_ju(j, "natLevel", (uint64_t)nat_level(c));
    op_ju(j, "tcpNatLevel", (uint64_t)tcp_nat_level(c));
    op_ju(j, "activeRelays", count_active_relays(c));
    report_nat_subclasses(c, j);
    report_families(c, j);
    uint64_t tcp_gen = 0, udp_gen = 0;
    attach_port_telemetry(c, j, &tcp_gen, &udp_gen);
    /* The refresh frame carries the addresses too: the login happens before the
     * IPv4 mapping is known, so without this a host whose NIC is public keeps an
     * empty public address in the registry forever. */
    op_js(j, "IPv4", addr_text_set(c->ip[OP_FAM_V4])
                       ? c->ip[OP_FAM_V4]
                       : (local_is_public(c->local_ip[OP_FAM_V4]) ? c->local_ip[OP_FAM_V4] : ""));
    op_js(j, "lanIP", lan_v4);
    if (!ws_json(c, 6, 0, j)) {
        if (tcp_gen > c->last_tcp_telemetry_at)
            c->last_tcp_telemetry_at = tcp_gen;
        if (udp_gen > c->last_udp_telemetry_at)
            c->last_udp_telemetry_at = udp_gen;
    }
    json_object_put(j);
}
/* A host whose NIC carries the public address has a public "LAN" address: report it
 * as the public one too, so the registry shows the same value in both fields instead
 * of an empty public address waiting for a mapping that does not exist. */
/* The client seeds both v4 slots with "0.0.0.0" at init, so a non-empty check alone
 * reports a bogus address: nothing learns the real value and "is this our own address"
 * can never match. Treat the placeholder as unset everywhere. */
static int addr_text_set(const char *text) {
    return text && text[0] && strcmp(text, "0.0.0.0");
}
static int local_is_public(const char *text) {
    struct in_addr address;
    if (!text || !*text || inet_pton(AF_INET, text, &address) != 1)
        return 0;
    uint32_t value = ntohl(address.s_addr);
    unsigned first = value >> 24, second = (value >> 16) & 0xff;
    if (!first || first == 10 || first == 127 || first >= 224)
        return 0;
    if (first == 172 && second >= 16 && second <= 31)
        return 0;
    if (first == 192 && second == 168)
        return 0;
    if (first == 169 && second == 254)
        return 0;
    if (first == 100 && second >= 64 && second <= 127)
        return 0;
    return 1;
}
static void report_nat(fastp2p_client *c) {
    json_object *j = json_object_new_object();
    report_port_mapping(c, j);
    op_ju(j, "udpNatType", (uint64_t)c->nat[OP_FAM_V4].type);
    op_ju(j, "tcpNatType", c->tcp_nat.family[OP_FAM_V4].type);
    op_ju(j, "tcpNatSamples", c->tcp_nat.family[OP_FAM_V4].samples);
    op_ju(j, "tcpNatDestinationIPs", c->tcp_nat.family[OP_FAM_V4].destinations);
    op_ju(j, "natLevel", (uint64_t)nat_level(c));
    op_ju(j, "tcpNatLevel", (uint64_t)tcp_nat_level(c));
    op_ju(j, "activeRelays", count_active_relays(c));
    /* Which port the mapping class describes: the peer port (1) is the mapping an
     * operator has to open, an ephemeral one (0) is a port no rule can name. */
    op_ju(j, "natPeerPort", (uint64_t)c->nat[OP_FAM_V4].measured_shared);
    /* Whether the mapping also holds for a destination we have not measured is
     * unknown (-1) rather than assumed, so the console can tell the two apart. */
    if (c->nat[OP_FAM_V4].addr_dep >= 0)
        op_ju(j, "natAddrDep", (uint64_t)c->nat[OP_FAM_V4].addr_dep);
    report_nat_subclasses(c, j);
    report_families(c, j);
    uint64_t tcp_gen = 0, udp_gen = 0;
    attach_port_telemetry(c, j, &tcp_gen, &udp_gen);
    /* NAT refresh must not replay gateway rules or managed configuration. */
    char lan_buf[OP_ADDR_TEXT] = "";
    op_js(j, "IPv4", addr_text_set(c->ip[OP_FAM_V4])
                       ? c->ip[OP_FAM_V4]
                       : (local_is_public(c->local_ip[OP_FAM_V4]) ? c->local_ip[OP_FAM_V4] : ""));
    op_js(j, "lanIP", primary_lan_ipv4(c, lan_buf));
    if (!ws_json(c, 6, 9, j)) { /* 6/8 is reserved for managed configuration ACKs. */
        if (tcp_gen > c->last_tcp_telemetry_at)
            c->last_tcp_telemetry_at = tcp_gen;
        if (udp_gen > c->last_udp_telemetry_at)
            c->last_udp_telemetry_at = udp_gen;
    }
    json_object_put(j);
}
static void send_heartbeat(fastp2p_client *c) {
    c->heartbeat_sent = wall();
    c->heartbeat_at = mono();
    ws_json(c, 1, 0, NULL);
}
static op_once curl_once = OP_ONCE_INIT;
static CURLcode curl_initialization;
static void initialize_curl(void) {
    curl_initialization = curl_global_init(CURL_GLOBAL_DEFAULT);
}
static void emit_step_context(fastp2p_client *c);
static void close_gateway(fastp2p_client *c) {
    if (c->ws) {
        curl_multi_remove_handle(c->multi, c->ws);
        curl_easy_cleanup(c->ws);
        c->ws = NULL;
    }
    if (c->resolve) {
        curl_slist_free_all(c->resolve);
        c->resolve = NULL;
    }
    /* A new control connection can mean a new path (the laptop moved from Wi-Fi to a
     * mobile network), so the ladder is measured again as soon as it is up. */
    c->path_recheck_at = 0;
    c->ws_connected = 0;
    c->gateway_tcp_probe_v2 = 0;
    c->gateway_tcp_probe_v3 = 0;
    c->gateway_tcp_probe_v4 = 0;
    c->tcp_nat.gateway_probe_v4 = 0;
    c->ws_socket = CURL_SOCKET_BAD;
    c->ws_remaining = 0;
    c->login_ok = c->report_ok = 0;
    c->last_tcp_telemetry_at = c->last_udp_telemetry_at = 0;
    op_buffer_clear(&c->ws_rx);
    op_buffer_clear(&c->ws_tx);
    for (int i = 0; i < NT; ++i)
        close_tunnel(c, i, NULL);
    if (c->running && !c->stopping) {
        if (c->gateway_fast_fallback) {
            c->gateway_fast_fallback = 0;
            c->reconnect_at = mono() + 50 * MS;
        } else {
            unsigned shift = c->reconnect_attempt < 5 ? (unsigned)c->reconnect_attempt++ : 5;
            c->reconnect_at = mono() + ((uint64_t)1 << shift) * NS;
        }
        set_state(c, FASTP2P_RECONNECTING, "gateway disconnected; retry scheduled");
        emit_step_context(c);
    }
}
/* One line next to every disconnect: the tick timing and how long this process has been up.
 * A step that blocks and a session the gateway closes are the same event seen from two
 * sides, and this is the half only the client can put a number on. The peak is cleared here
 * so one stall produces one line instead of one per reconnect. */
static void emit_step_context(fastp2p_client *c) {
    uint64_t last = 0, max = 0, now = mono();
    unsigned slow = 0;
    fp_tcp_nat_step_stats(&c->tcp_nat, &last, &max, &slow);
    uint64_t uptime = c->started_mono && now > c->started_mono ? (now - c->started_mono) / NS : 0;
    char note[224];
    snprintf(note, sizeof(note),
             "last step %llu ms, max %llu ms, targets=%u, resolver=%s, uptime=%llu s",
             (unsigned long long)(last / (NS / 1000)), (unsigned long long)(max / (NS / 1000)),
             c->tcp_nat.family[OP_FAM_V4].target_count,
             fp_tcp_nat_resolver_running(&c->tcp_nat) ? "worker" : "inline",
             (unsigned long long)uptime);
    emit(c, FASTP2P_EVENT_TUNNEL, 0, 0, note);
    fp_tcp_nat_step_stats_reset(&c->tcp_nat);
}
static void gateway_retry_next_family(fastp2p_client *c, int allow_fast) {
    c->gateway_fast_fallback = 0;
    if (!c->gateway_dual) {
        c->gateway_family_mode = 0;
        c->gateway_failures = 0;
        return;
    }
    if (c->login_ok)
        return;
    char *pip = NULL;
    int failed_fam = -1;
    if (c->ws && curl_easy_getinfo(c->ws, CURLINFO_PRIMARY_IP, &pip) == CURLE_OK && pip && *pip)
        failed_fam = strchr(pip, ':') ? OP_FAM_V6 : OP_FAM_V4;
    if (c->gateway_family_mode == 0) {
        c->gateway_family_mode = (failed_fam == OP_FAM_V4) ? 2 : 1;
        c->gateway_prefer_v6 = (c->gateway_family_mode == 2);
        c->gateway_fast_fallback = allow_fast ? 1 : 0;
        c->gateway_failures = 0;
    } else if (c->gateway_family_mode == 1) {
        c->gateway_family_mode = 2;
        c->gateway_prefer_v6 = 1;
        c->gateway_failures = 0;
    } else {
        c->gateway_family_mode = 1;
        c->gateway_prefer_v6 = 0;
        c->gateway_failures = 0;
    }
}
static void gateway_failed(fastp2p_client *c) {
    /* The generic text below cannot tell a rejected option from a missing CA, and a
     * platform-specific setup failure looks identical to a refused connection. */
    {
        char detail[320];
        snprintf(detail, sizeof(detail), "WSS setup failed: host=%s port=%u ca=%s resolve=%s",
                 c->tls_host ? c->tls_host : c->host, (unsigned)c->port,
                 c->ca[0] || c->ca_pem ? "set" : "builtin", c->resolve ? "pinned" : "none");
        emit(c, FASTP2P_EVENT_ERROR, 0, FASTP2P_EIO, detail);
    }
    gateway_retry_next_family(c, 0);
    emit(c, FASTP2P_EVENT_ERROR, 0, FASTP2P_EIO,
         "WSS connection failed: check gateway address, CA, certificate hostname and token");
    close_gateway(c);
}
/* Same failure, but carrying the library's own reason. The generic message above
 * cannot distinguish an unreachable host from an unreadable CA or a hostname
 * mismatch, which is exactly what a reported failure usually needs. */
static void gateway_failed_curl(fastp2p_client *c, CURLcode rv) {
    gateway_retry_next_family(c, 1);
    char message[448];
    if (c->curl_error[0])
        snprintf(message, sizeof(message), "WSS connection failed: %s (curl %d): %s",
                 curl_easy_strerror(rv), (int)rv, c->curl_error);
    else
        snprintf(message, sizeof(message), "WSS connection failed: %s (curl %d)",
                 curl_easy_strerror(rv), (int)rv);
    emit(c, FASTP2P_EVENT_ERROR, 0, FASTP2P_EIO, message);
    close_gateway(c);
}
static void connect_gateway(fastp2p_client *c) {
    c->ws = curl_easy_init();
    if (!c->ws) {
        gateway_failed(c);
        return;
    }
    /* Re-resolve on every attempt: a gateway that moved to another address after
     * a DNS failover or a restart must be reachable without restarting the
     * client. A failed lookup keeps the addresses resolved last time. */
    int resolved = resolve_any_families(c->host, c->port, FAM_BOTH, &c->gateway, c->gateway_addr);
    if (resolved)
        c->gateway_families = resolved;
    /* The reachable set can change between attempts (a service that started
     * before IPv6 came up, a family that lost its route), and the login query
     * is what tells the gateway which families this node speaks. */
    refresh_families(c);
    /* SPEC: a v6 literal host must be bracketed in the URL authority, while
     * a plain name or v4 literal is unchanged. */
    char urlhost[300];
    const char *tls_host = c->tls_host ? c->tls_host : c->host;
    if (strchr(tls_host, ':'))
        snprintf(urlhost, sizeof(urlhost), "[%s]", tls_host);
    else
        snprintf(urlhost, sizeof(urlhost), "%s", tls_host);
    snprintf(c->path, sizeof(c->path),
             "wss://%s:%u/api/v1/login?node=%s&token=%" PRIu64
             "&protocol=" WIRE_PROTOCOL
             "&version=%s&nattype=%d&tcpnattype=%u&families=%d&sharebandwidth=0&nodeRename=1",
             urlhost, c->port, c->node, c->token, WIRE_VERSION, c->nat[OP_FAM_V4].type,
             c->tcp_nat.family[OP_FAM_V4].type, c->families_wanted);
    if (c->automatic_node) {
        char hostname[32];
        node_base(hostname, c->hostname);
        size_t used = strlen(c->path);
        snprintf(c->path + used, sizeof(c->path) - used, "&autonode=1&deviceid=%s&hostname=%s",
                 c->device_id, hostname);
    } else if (c->device_id[0]) {
        /* A fixed node name still has to say which device is asking: the gateway only
         * lets the device that owns an automatically created record claim that name,
         * and without the device id it cannot tell who is claiming. An older gateway
         * ignores the parameter. */
        size_t used = strlen(c->path);
        snprintf(c->path + used, sizeof(c->path) - used, "&deviceid=%s", c->device_id);
    }
    /* One pinned answer per *usable* family, v4 first so the preferred family
     * keeps the historical order (SPEC). A family this host cannot route to
     * is deliberately left out: pinning it would let curl start the connection
     * on an address that will never answer and burn the whole connect timeout
     * before it falls back, which is exactly what happens on a host that
     * resolves AAAA but has no working IPv6 uplink. */
    c->resolve = NULL;
    char addresses[OP_FAM_COUNT][OP_ADDR_TEXT] = {{0}};
    for (int family = 0; family < OP_FAM_COUNT; ++family) {
        if (!c->gateway_addr[family].len || !family_wanted(c, family))
            continue;
        if (op_addr_text(&c->gateway_addr[family], addresses[family], sizeof(addresses[family])))
            addresses[family][0] = 0;
    }
    int ipv4 = addresses[OP_FAM_V4][0] != 0, ipv6 = addresses[OP_FAM_V6][0] != 0;
    int use_v4 = ipv4, use_v6 = ipv6;
    long ipresolve = CURL_IPRESOLVE_WHATEVER;
    c->gateway_dual = ipv4 && ipv6;
    if (!c->gateway_dual)
        c->gateway_family_mode = 0;
    if (c->gateway_dual) {
        /* libcurl Happy Eyeballs always tries IPv6 ahead of IPv4 regardless of the
         * address order inside CURLOPT_RESOLVE, and never falls back once TCP SYN-ACK
         * completes (e.g. a router/proxy answering IPv6 TCP and resetting TLS with
         * curl 35). Pin a single family after any pre-login dual-stack failure. */
        if (c->gateway_family_mode == 1)
            use_v6 = 0;
        else if (c->gateway_family_mode == 2)
            use_v4 = 0;
    }
    if (use_v4 && !use_v6)
        ipresolve = CURL_IPRESOLVE_V4;
    else if (use_v6 && !use_v4)
        ipresolve = CURL_IPRESOLVE_V6;
    if (use_v4 || use_v6) {
        char entry[512];
        int length = 0;
        if (use_v4 && use_v6) {
            int v6_first = c->gateway_prefer_v6;
            length = v6_first
                         ? snprintf(entry, sizeof(entry), "%s:%u:[%s],%s", urlhost, c->port,
                                    addresses[OP_FAM_V6], addresses[OP_FAM_V4])
                         : snprintf(entry, sizeof(entry), "%s:%u:%s,[%s]", urlhost, c->port,
                                    addresses[OP_FAM_V4], addresses[OP_FAM_V6]);
        } else if (use_v4) {
            length = snprintf(entry, sizeof(entry), "%s:%u:%s", urlhost, c->port,
                              addresses[OP_FAM_V4]);
        } else {
            length = snprintf(entry, sizeof(entry), "%s:%u:[%s]", urlhost, c->port,
                              addresses[OP_FAM_V6]);
        }
        if (length > 0 && (size_t)length < sizeof(entry))
            c->resolve = curl_slist_append(NULL, entry);
    /* Which endpoint the control connection actually dials, and which families the
     * resolver offered: a failure here is otherwise indistinguishable from a
     * rejected handshake in the log. */
    {
        char message[640];
        /* Never echo the login URL: it carries the install token, and one of the
         * release tests asserts the token never appears in client output. */
        snprintf(message, sizeof(message), "gateway dial: %s:%u (v4=%s v6=%s)",
                 urlhost, c->port, use_v4 ? addresses[OP_FAM_V4] : "",
                 use_v6 ? addresses[OP_FAM_V6] : "");
        emit(c, FASTP2P_EVENT_TUNNEL, 0, 0, message);
    }
    }
    if (!c->resolve) {
        gateway_failed(c);
        return;
    }
#define SETOPT(option, value)                                                                      \
    do {                                                                                           \
        if (curl_easy_setopt(c->ws, (option), (value)) != CURLE_OK) {                              \
            gateway_failed(c);                                                                     \
            return;                                                                                \
        }                                                                                          \
    } while (0)
    c->curl_error[0] = 0;
    SETOPT(CURLOPT_ERRORBUFFER, c->curl_error);
    SETOPT(CURLOPT_URL, c->path);
    SETOPT(CURLOPT_RESOLVE, c->resolve);
    SETOPT(CURLOPT_IPRESOLVE, ipresolve);
    SETOPT(CURLOPT_CONNECT_ONLY, 2L);
    SETOPT(CURLOPT_CONNECTTIMEOUT_MS, 10000L);
    SETOPT(CURLOPT_NOSIGNAL, 1L);
    SETOPT(CURLOPT_PROXY, "");
    SETOPT(CURLOPT_SSL_VERIFYPEER, 1L);
    SETOPT(CURLOPT_SSL_VERIFYHOST, 2L);
    SETOPT(CURLOPT_SSLVERSION, (long)CURL_SSLVERSION_TLSv1_2);
    SETOPT(CURLOPT_PROTOCOLS_STR, "wss");
    if (fp_tls_set_ca(c->ws, c->ca, c->ca_pem) != CURLE_OK) {
        gateway_failed(c);
        return;
    }
#ifdef _WIN32
    if (c->ca[0] || c->ca_pem)
        SETOPT(CURLOPT_SSL_OPTIONS, (long)CURLSSLOPT_REVOKE_BEST_EFFORT);
#endif
#undef SETOPT
    if (curl_multi_add_handle(c->multi, c->ws) != CURLM_OK)
        gateway_failed(c);
}
static void service_gateway(fastp2p_client *c) {
    int active = 0;
    if (curl_multi_perform(c->multi, &active) != CURLM_OK) {
        gateway_failed(c);
        return;
    }
    int remaining;
    CURLMsg *message;
    while ((message = curl_multi_info_read(c->multi, &remaining))) {
        if (message->msg != CURLMSG_DONE || message->easy_handle != c->ws)
            continue;
        if (message->data.result != CURLE_OK) {
            gateway_failed_curl(c, message->data.result);
            return;
        }
        if (curl_easy_getinfo(c->ws, CURLINFO_ACTIVESOCKET, &c->ws_socket) != CURLE_OK ||
            c->ws_socket == CURL_SOCKET_BAD) {
            gateway_failed(c);
            return;
        }
        c->ws_connected = 1;
        c->last_rx = mono();
        char *ip = NULL;
        if (curl_easy_getinfo(c->ws, CURLINFO_LOCAL_IP, &ip) == CURLE_OK && ip) {
            op_addr local;
            if (!op_addr_from_text(&local, ip, 0)) {
                op_addr_copy(&c->control_local, &local);
                int index = op_family_index(op_addr_family(&local));
                if (index >= 0)
                    address_text_out(c->local_ip[index], ip, index);
            }
        }
        report_client(c);
        send_heartbeat(c);
    }
    if (!c->ws || !c->ws_connected)
        return;
    for (int i = 0; i < 16 && op_buffer_size(&c->ws_tx); ++i) {
        size_t available = op_buffer_size(&c->ws_tx);
        const uint8_t *p = c->ws_tx.data + c->ws_tx.offset;
        int first = c->ws_remaining == 0;
        if (first) {
            if (available < 8 || op_u32(p) > OP_FRAME_LIMIT || available < 8 + op_u32(p)) {
                gateway_failed(c);
                return;
            }
            c->ws_remaining = 8 + op_u32(p);
        }
        size_t sent = 0;
        CURLcode rv =
            curl_ws_send(c->ws, p, c->ws_remaining, &sent, first ? (curl_off_t)c->ws_remaining : 0,
                         CURLWS_BINARY | CURLWS_OFFSET);
        if (sent > c->ws_remaining) {
            gateway_failed(c);
            return;
        }
        c->ws_remaining -= sent;
        op_buffer_consume(&c->ws_tx, sent);
        if (rv == CURLE_AGAIN)
            break;
        if (rv != CURLE_OK) {
            gateway_failed_curl(c, rv);
            return;
        }
        if (!sent)
            break;
    }
    for (int i = 0; i < 32; ++i) {
        uint8_t bytes[16384];
        size_t received = 0;
        const struct curl_ws_frame *meta = NULL;
        CURLcode rv = curl_ws_recv(c->ws, bytes, sizeof(bytes), &received, &meta);
        if (rv == CURLE_AGAIN)
            break;
        if (rv != CURLE_OK) {
            gateway_failed_curl(c, rv);
            return;
        }
        if (!meta || (meta->flags & CURLWS_CLOSE)) {
            close_gateway(c);
            return;
        }
        if (meta->flags & (CURLWS_PING | CURLWS_PONG))
            continue;
        if (!(meta->flags & CURLWS_BINARY) ||
            op_buffer_add(&c->ws_rx, bytes, received, OP_FRAME_LIMIT + 8)) {
            gateway_failed(c);
            return;
        }
        if (!meta->bytesleft && !(meta->flags & CURLWS_CONT)) {
            uint16_t main, sub;
            uint8_t *body = NULL;
            size_t length;
            int result = op_frame_take(&c->ws_rx, &main, &sub, &body, &length);
            if (result != 1 || op_buffer_size(&c->ws_rx)) {
                free(body);
                gateway_failed(c);
                return;
            }
            control_message(c, main, sub, body, length);
            free(body);
            if (c->stopping)
                break;
        }
    }
}
/* Close whatever sockets one family's discovery still owns. The classification
 * already lives in `type`, so nothing else has to survive the close. */
static void nat_discovery_close(nat_discovery *n) {
    /* A borrowed descriptor is the peer listener: closing it would take every QUIC
     * connection accepted on it (and every later direct dial) down with it, and
     * nothing would rebuild it until the next start. */
    if (n->fd >= 0 && !n->shared)
        op_close(n->fd);
    n->fd = -1;
    if (n->fd2 >= 0)
        op_close(n->fd2);
    n->fd2 = -1;
}
static void nat_discovery_finish(fastp2p_client *c, int family) {
    nat_discovery *n = &c->nat[family];
    n->measured_shared = n->shared;
    n->measured_at = mono();
    if (!n->measured_at)
        n->measured_at = 1;
    nat_discovery_close(n);
    n->shared = 0;
    if (family == OP_FAM_V4 && c->nat_override)
        n->type = c->nat_override;
    /* Say which port the verdict describes: an operator opening the peer port needs to
     * know it is that mapping being classified, and the console shows the same fact as
     * natPeerPort. */
    if (family == OP_FAM_V4 && n->measured_shared && n->type != NAT_UNKNOWN)
        emit(c, FASTP2P_EVENT_TUNNEL, 0, 0,
             "UDP NAT mapping measured from the peer port");
}
/* Start the ladder for one family. The peer port is preferred whenever a listener
 * owns it: the mapping a firewall rule can name is that one, and classifying an
 * ephemeral port described a mapping nothing can be opened for. */
static int nat_discovery_open(fastp2p_client *c, int family) {
    nat_discovery *n = &c->nat[family];
    nat_discovery_close(n);
    n->shared = 0;
    n->phase = 0;
    n->retries = 0;
    n->dep_phase = 0;
    n->dep_attempt = 0;
    n->dep_port = 0;
    n->port = n->second = n->port2 = 0;
    n->local_port = n->local_port2 = 0;
    n->addr_dep = -1;
    n->udp_addr_only = -1;
    n->ladder_done = 0;
    n->observed.len = 0;
    n->type = NAT_UNKNOWN;
    if (family == OP_FAM_V4 && c->nat_override)
        n->type = c->nat_override;
    if (family == OP_FAM_V4 && c->udp_listener[OP_FAM_V4] >= 0) {
        n->fd = c->udp_listener[OP_FAM_V4];
        n->shared = 1;
    } else {
        n->fd = socket_bound(1, family == OP_FAM_V4 ? NULL : "::", 0, 0);
    }
    if (n->fd < 0)
        return 0;
    n->local_port = socket_port(n->fd);
    n->phase = 1;
    n->deadline = mono() + 2 * NS;
    op_addr peer = c->gateway_addr[family];
    op_addr_set_port(&peer, 27180);
    /* A send failure is not fatal: the deadline reports it, exactly as the old
     * single-family discovery did. */
    (void)udp_probe_packet(n->fd, &peer);
    return 1;
}
/* Is `host` the gateway's own domain, or a name under it (stun.example.net for a
 * gateway at example.net)? A server the project runs itself is the better witness for
 * the second-address question: it is a machine somebody here controls, while a public
 * one may rate-limit, answer from an unexpected address or vanish. An IP literal
 * matches nothing, so a numeric server list keeps its plain order. */
static int host_under(const char *host, const char *domain) {
    size_t h = host ? strlen(host) : 0, d = domain ? strlen(domain) : 0;
    if (!h || !d || h < d || strcmp(host + h - d, domain))
        return 0;
    return h == d || host[h - d - 1] == '.';
}
/* A private or loopback address is not a mapping an internet peer can reach. When the
 * gateway answers with one of these it is inside our own network (a self-hosted gateway
 * on the office LAN is the normal case), so its observation describes the LAN hop and
 * comparing it with a public server's answer would classify every such node as
 * symmetric. */
static int address_not_translated(const op_addr *a) {
    /* "Not routable" is the platform's wording for loopback, link-local, ULA and the
     * private ranges; CGNAT stays routable on purpose, because a carrier peer behind it
     * is still reachable through its mapping. */
    return a && a->len && !op_addr_routable(a);
}
/* One mapping observation, split into the two axes a punch plan cares about: a mapping
 * that keeps its public address and moves only its port still leaves a peer a
 * one-dimensional search, while a mapping whose address follows the destination leaves
 * it nothing to aim at. */
static void nat_mapping_axes(const op_addr *mapped, const op_addr *observed,
                             uint16_t measured_port, int *address_stable, int *port_stable) {
    if (address_stable)
        *address_stable = !observed->len || same_ip(mapped, observed);
    if (port_stable)
        *port_stable = op_addr_port(mapped) == measured_port;
}
/* Ask one outside server what our mapping looks like from a second destination
 * address, from the same socket (the same mapping). The gateway's probe ports share
 * one address, so only this can tell a cone from a NAT that keys its mapping on the
 * destination address. Returns 1 when the question is in flight. */
static void udp_stun_resolve_reset(fastp2p_client *c, int wait) {
    if (!c)
        return;
    fp_tcp_resolver *r = c->udp_resolver;
    c->udp_resolver = NULL;
    fp_resolver_stop(r, wait);
    memset(c->stun_resolved, 0, sizeof(c->stun_resolved));
    memset(c->stun_resolve_state, 0, sizeof(c->stun_resolve_state));
    c->stun_resolve_pending = 0;
    c->stun_resolve_started = 0;
}
static void udp_stun_resolve_start(fastp2p_client *c) {
    if (!c || c->stun_count <= 0 || c->stun_resolve_started)
        return;
    c->stun_resolve_started = 1;
    memset(c->stun_resolved, 0, sizeof(c->stun_resolved));
    memset(c->stun_resolve_state, 0, sizeof(c->stun_resolve_state));
    c->stun_resolve_pending = 0;
    int need_dns = 0;
    for (int i = 0; i < c->stun_count && i < FP_STUN_MAX_SERVERS; ++i) {
        op_addr literal;
        memset(&literal, 0, sizeof(literal));
        if (!op_addr_from_text(&literal, c->stun_host[i], c->stun_port[i]) &&
            op_addr_family(&literal) == AF_INET) {
            c->stun_resolved[i] = literal;
            c->stun_resolve_state[i] = 1;
        } else {
            need_dns = 1;
        }
    }
    if (!need_dns || c->tcp_nat.inline_resolution)
        return;
    if (!c->udp_resolver)
        c->udp_resolver = fp_resolver_start(c->tcp_nat.resolve);
    if (!c->udp_resolver)
        return;
    for (int i = 0; i < c->stun_count && i < FP_STUN_MAX_SERVERS; ++i) {
        if (c->stun_resolve_state[i])
            continue;
        if (fp_resolver_submit(c->udp_resolver, c->stun_host[i], c->stun_port[i], (uint32_t)i))
            ++c->stun_resolve_pending;
        else
            c->stun_resolve_state[i] = 2;
    }
}
static void udp_stun_resolve_drain(fastp2p_client *c) {
    if (!c || !c->udp_resolver)
        return;
    fp_tcp_resolve_answer batch[FP_TCP_RESOLVE_QUEUE];
    unsigned n = fp_resolver_drain(c->udp_resolver, batch, FP_TCP_RESOLVE_QUEUE);
    for (unsigned i = 0; i < n; ++i) {
        uint32_t idx = batch[i].tag;
        if (idx >= FP_STUN_MAX_SERVERS || c->stun_resolve_state[idx] != 0)
            continue;
        if (batch[i].ok && op_addr_family(&batch[i].address) == AF_INET) {
            c->stun_resolved[idx] = batch[i].address;
            c->stun_resolve_state[idx] = 1;
        } else {
            c->stun_resolve_state[idx] = 2;
        }
        if (c->stun_resolve_pending)
            --c->stun_resolve_pending;
    }
}
static int nat_discovery_probe_second_ip(fastp2p_client *c, int family, uint64_t now) {
    nat_discovery *n = &c->nat[family];
    if (family != OP_FAM_V4 || c->stun_count <= 0)
        return 0;
    udp_stun_resolve_start(c);
    udp_stun_resolve_drain(c);
    /* Two passes: first a server under the gateway's own name, then any whose address
     * is not the gateway's. The default list puts a public server first, so without
     * this the question would always be asked of a third party even when the project
     * runs its own. */
    for (int pass = 0; pass < 2; ++pass) {
        for (int i = 0; i < c->stun_count && i < FP_STUN_MAX_SERVERS; ++i) {
            if (pass == 0 && !host_under(c->stun_host[i], c->host))
                continue;
            op_addr address;
            if (c->stun_resolve_state[i] == 1) {
                address = c->stun_resolved[i];
            } else if (!c->udp_resolver && c->stun_resolve_state[i] == 0) {
                if (!(resolve_any_families(c->stun_host[i], c->stun_port[i], FAM_V4, &address, NULL) & FAM_V4)) {
                    c->stun_resolve_state[i] = 2;
                    continue;
                }
                c->stun_resolved[i] = address;
                c->stun_resolve_state[i] = 1;
            } else {
                continue;
            }
            /* The gateway's own address would repeat the question already answered. */
            if (same_ip(&address, &c->gateway_addr[family]))
                continue;
            for (int t = 0; t < FP_STUN_NONCE; ++t)
                n->dep_tid[t] = (uint8_t)random_id();
            uint8_t request[64];
            size_t length = fp_stun_request(request, sizeof(request), n->dep_tid, 0, 0);
            if (!length)
                continue;
            n->dep_addr = address;
            snprintf(n->dep_host, sizeof(n->dep_host), "%s", c->stun_host[i]);
            n->dep_attempt = 0;
            n->dep_phase = 1;
            n->dep_deadline = now + 600 * MS;
            (void)op_sendto(n->fd, request, length, MSG_DONTWAIT, &address.u.sa, address.len);
            return 1;
        }
    }
    if (c->udp_resolver && c->stun_resolve_pending > 0) {
        /* Async DNS is still in flight: park in dep_phase=2 without blocking WSS. */
        if (n->dep_phase != 2) {
            n->dep_phase = 2;
            n->dep_deadline = now + 2 * NS;
        }
        return 1;
    }
    return 0;
}
static void nat_discovery_reconcile_second_ip(nat_discovery *n) {
    if (!n || (n->type != NAT_EASY_SYM_INC && n->type != NAT_EASY_SYM_DEC))
        return;
    if (n->addr_dep == 1) {
        n->type = NAT_HARD_SYM;
        return;
    }
    if (n->addr_dep == 0 && n->dep_port >= 1024u && n->port >= 1024u) {
        uint16_t refs[3] = {n->port, n->second, n->port2};
        uint16_t min_d = UINT16_MAX;
        for (unsigned i = 0; i < 3u; ++i) {
            if (refs[i] < 1024u)
                continue;
            uint16_t d1 = tcp_port_fwd_diff(n->dep_port, refs[i]);
            uint16_t d2 = tcp_port_fwd_diff(refs[i], n->dep_port);
            uint16_t d = d1 < d2 ? d1 : d2;
            if (d < min_d)
                min_d = d;
        }
        if (min_d != UINT16_MAX && min_d > 1024u)
            n->type = NAT_HARD_SYM;
    }
}
/* One reply of the ladder, from whichever socket delivered it. Returns 1 when the
 * datagram was this family's answer. */
static int nat_discovery_reply(fastp2p_client *c, int family, const uint8_t *data,
                               size_t length, const op_addr *from, uint64_t now) {
    nat_discovery *n = &c->nat[family];
    if (!n->phase || length < 8)
        return 0;
    if (n->dep_phase == 1) {
        fp_stun_mapped mapped;
        if (op_address_equal(&from->u.sa, from->len, &n->dep_addr.u.sa, n->dep_addr.len) &&
            fp_stun_response(data, length, n->dep_tid, &mapped) && mapped.valid) {
            int address_stable = 0, port_stable = 0;
            nat_mapping_axes(&mapped.address, &n->observed, n->port, &address_stable, &port_stable);
            n->addr_dep = address_stable ? 0 : 1;
            n->dep_port = address_stable ? op_addr_port(&mapped.address) : 0;
            n->dep_phase = 0;
            /* Only a ladder that called itself a cone can be corrected here: when the
             * ports already moved, the ladder's own class stands and this answer fills
             * in the address axis — except when an apparent Easy-Sym step was an
             * artifact of probing one destination IP on a per-destination hashed CGNAT. */
            int was_cone = n->type == NAT_CONE;
            if (was_cone) {
                n->udp_addr_only = (address_stable && !port_stable) ? 1 : 0;
                if (!(address_stable && port_stable))
                    n->type = NAT_HARD_SYM;
            } else {
                nat_discovery_reconcile_second_ip(n);
            }
            char note[300];
            if (was_cone) {
                snprintf(note, sizeof(note),
                         (address_stable && port_stable)
                             ? "UDP mapping holds for a second destination address (%s)"
                             : "UDP mapping follows the destination address (%s); treating it as symmetric",
                         n->dep_host[0] ? n->dep_host : "the outside server");
            } else {
                /* Ports were already known to move; what this answer adds is whether the
                 * address a peer sees stays the one we publish, which is the difference
                 * between a one-dimensional search and none at all. */
                snprintf(note, sizeof(note),
                         address_stable
                             ? "UDP address holds while the ports move (%s); only the port axis is unpredictable"
                             : "UDP address follows the destination too (%s); nothing about the mapping is predictable",
                         n->dep_host[0] ? n->dep_host : "the outside server");
            }
            emit(c, FASTP2P_EVENT_TUNNEL, 0, 0, note);
            /* Publish the new field as soon as there is one: the login may already have
             * carried the verdict from before this answer arrived. */
            if (c->ws && c->login_ok)
                report_nat(c);
            if (n->ladder_done)
                nat_discovery_finish(c, family);
            return 1;
        }
    }
    uint16_t expected = n->phase == 3 ? 27180 : (uint16_t)(27179 + n->phase);
    op_addr expect = c->gateway_addr[family];
    op_addr_set_port(&expect, expected);
    if (!op_address_equal(&from->u.sa, from->len, &expect.u.sa, expect.len) ||
        op_u16(data + 4) != 2 || op_u32(data) != (uint32_t)(length - 8))
        return 0;
    json_object *j = op_json(data + 8, length - 8);
    uint64_t port = op_integer(j, "port");
    const char *text = op_string(j, "IP");
    int accepted = port > 0 && port <= 65535 && address_of_family(text, family);
    if (accepted) {
        if (family == OP_FAM_V4)
            record_observed_udp_ttl(c, n->phase == 3 && n->fd2 >= 0 ? n->fd2 : n->fd,
                                    op_integer(j, "obsTtl"));
        /* Index 0 is exactly what the old `ip` field held. */
        snprintf(c->ip[family], OP_ADDR_TEXT, "%s", text);
        if (op_addr_from_text(&n->observed, text, (uint16_t)port))
            n->observed.len = 0;
        if (n->phase == 1) {
            n->port = (uint16_t)port;
            n->phase = 2;
            n->deadline = now + 2 * NS;
            op_addr peer = c->gateway_addr[family];
            op_addr_set_port(&peer, 27181);
            udp_probe_packet(n->fd, &peer);
        } else if (n->phase == 2) {
            n->second = (uint16_t)port;
            if (n->port == port) {
                /* Same mapping for a different destination port: this is what a cone
                 * looks like from one address, and it is published straight away so the
                 * question below cannot delay the login. A NAT that keys its mapping on
                 * the destination address answers differently there; that corrects the
                 * verdict over 6/9 a moment later. */
                n->type = NAT_CONE;
                n->measured_shared = n->shared;
                op_addr seen;
                int comparable = !op_addr_from_text(&seen, c->ip[family], n->port) &&
                                 !address_not_translated(&seen);
                if (!comparable || !nat_discovery_probe_second_ip(c, family, now))
                    nat_discovery_finish(c, family);
                else
                    n->ladder_done = 1;
            } else {
                n->udp_addr_only = 0;
                /* Ports move with the destination port. The address axis is still worth
                 * asking: a plan that has to collide ports on both sides only works while
                 * the address a peer sees is the one we publish, so "address holds, ports
                 * move" and "both move" are different situations and only the first is
                 * worth spending a window on. Asked from the ladder socket, whose mapping
                 * is the one being described, while the second socket finishes the ladder. */
                op_addr seen;
                if (!op_addr_from_text(&seen, c->ip[family], n->port) &&
                    !address_not_translated(&seen))
                    (void)nat_discovery_probe_second_ip(c, family, now);
                /* Different mapping: symmetric. Probe from a second local port to
                 * see whether the next mapping is predictable. That port is ours,
                 * never the listener, so it is a plain ephemeral socket. */
                n->fd2 = socket_bound(1, family == OP_FAM_V4 ? NULL : "::", 0, 0);
                if (n->fd2 < 0) {
                    n->type = NAT_HARD_SYM;
                    nat_discovery_finish(c, family);
                } else {
                    n->local_port2 = socket_port(n->fd2);
                    n->phase = 3;
                    n->deadline = now + 2 * NS;
                    op_addr peer = c->gateway_addr[family];
                    op_addr_set_port(&peer, 27180);
                    udp_probe_packet(n->fd2, &peer);
                }
            }
        } else {
            n->port2 = (uint16_t)port;
            n->type = nat_classify(n->port, n->second, n->port2);
            nat_discovery_reconcile_second_ip(n);
            n->ladder_done = 1;
            /* The address question may still be in flight; its answer belongs to the
             * verdict, so the finish waits for it (one retry, so at most another 1.2 s
             * on a run that has already spent seconds in the ladder). */
            if (!n->dep_phase)
                nat_discovery_finish(c, family);
        }
    }
    if (j)
        json_object_put(j);
    return accepted;
}
/* One request/reply step of a family's UDP NAT discovery. This is the old
 * single-family sequence, unchanged: 2/0 to 27180, 2/0 to 27181, then a second
 * local port to 27180. Running it once per family keeps every IPv4 number and
 * timeout exactly what it was. */
static void tick_nat_family(fastp2p_client *c, int family, uint64_t now) {
    nat_discovery *n = &c->nat[family];
    if (n->fd < 0)
        return;
    /* Phase 3 always has a socket of its own; phases 1 and 2 read here only when the
     * probe did not borrow the listener (a borrowed one is read by its own loop). */
    op_socket fd = n->phase == 3 && n->fd2 >= 0 ? n->fd2 : (n->shared ? -1 : n->fd);
    if (fd >= 0) {
        uint8_t data[1024];
        op_addr from;
        memset(&from, 0, sizeof(from));
        from.len = (op_socklen)sizeof(from.u.storage);
        op_ssize received =
            op_recvfrom(fd, data, sizeof(data), MSG_DONTWAIT, &from.u.sa, &from.len);
        if (received > 0 && nat_discovery_reply(c, family, data, (size_t)received, &from, now))
            return;
    }
    if (n->dep_phase == 2) {
        udp_stun_resolve_drain(c);
        if (nat_discovery_probe_second_ip(c, family, now) && n->dep_phase == 1)
            return;
        if (c->stun_resolve_pending > 0 && now <= n->dep_deadline)
            return;
        n->dep_phase = 0;
        n->addr_dep = -1;
        if (n->type == NAT_UNKNOWN)
            n->type = NAT_CONE;
        if (n->ladder_done)
            nat_discovery_finish(c, family);
        return;
    }
    if (n->dep_phase == 1) {
        if (now <= n->dep_deadline)
            return;
        if (!n->dep_attempt) {
            /* One retry: a lost reply from a third party says nothing about the
             * mapping we are trying to measure. */
            n->dep_attempt = 1;
            n->dep_deadline = now + 600 * MS;
            uint8_t request[64];
            size_t length = fp_stun_request(request, sizeof(request), n->dep_tid, 0, 0);
            if (length)
                (void)op_sendto(n->fd, request, length, MSG_DONTWAIT, &n->dep_addr.u.sa,
                                n->dep_addr.len);
            return;
        }
        /* Silence must not turn a working cone into a symmetric verdict, and it must not
         * overwrite a class the ladder already reached, so an unanswered question leaves
         * the ladder's own answer standing. */
        n->dep_phase = 0;
        n->addr_dep = -1;
        if (n->type == NAT_UNKNOWN)
            n->type = NAT_CONE;
        if (n->ladder_done)
            nat_discovery_finish(c, family);
        return;
    }
    if (now > n->deadline) {
        /* Retry once from a fresh socket before declaring the mapping unknown:
         * a probe lost while the gateway is busy with a burst of reconnections
         * says nothing about the NAT. */
        if (n->retries < 2) {
            ++n->retries;
            /* A borrowed socket is not replaced: its mapping is the one the answer is
             * supposed to describe, and it has no stale state to dodge. Only a probe
             * that opened its own socket starts over from a fresh port. */
            if (!n->shared) {
                nat_discovery_close(n);
                n->fd = socket_bound(1, family == OP_FAM_V4 ? NULL : "::", 0, 0);
            }
            n->phase = 1;
            if (n->fd >= 0) {
                n->local_port = socket_port(n->fd);
                n->deadline = now + 2 * NS;
                op_addr peer = c->gateway_addr[family];
                op_addr_set_port(&peer, 27180);
                udp_probe_packet(n->fd, &peer);
                return;
            }
        }
        n->type = NAT_UNKNOWN;
        /* One diagnostic per run, exactly as the old single-family discovery
         * produced, even when v6 was the only family probed. */
        if (family == OP_FAM_V4 || !(c->gateway_families & FAM_V4))
            emit(c, FASTP2P_EVENT_ERROR, 0, FASTP2P_EIO,
                 "UDP NAT discovery unavailable; TCP transport can still be attempted");
        nat_discovery_finish(c, family);
    }
}
/* --- Public STUN probe ---------------------------------------------------
 * One socket carries every request, so all servers observe the same mapping;
 * that is what makes the cone/symmetric comparison meaningful. Per server we
 * send a plain request first (it yields the mapping and proves reachability),
 * then the same request with CHANGE-REQUEST asking for another port, then for
 * another address. A reply that arrives from a *different* source than the one
 * we addressed is the evidence the NAT's filter let a stranger through. */
/* Built-in probe servers are defined with fp_client_tcp_nat_config above. */

int fp_client_tcp_level_config(fastp2p_client *c, json_object *probe) {
    if (!c)
        return FASTP2P_OK;
    if (probe) {
        if (!json_object_is_type(probe, json_type_string))
            return FASTP2P_EINVAL;
        const char *text = json_object_get_string(probe);
        if (!*text) /* an empty string is an explicit opt-out */
            return fp_tcp_level_configure(&c->tcp_level, NULL) < 0 ? FASTP2P_EINVAL
                                                                  : FASTP2P_OK;
        return fp_tcp_level_configure(&c->tcp_level, text) < 0 ? FASTP2P_EINVAL : FASTP2P_OK;
    }
    /* No key: fall back to the built-in probe server so a node measures its TCP
     * filtering without any per-machine configuration. Resolution happens when the
     * probe starts, so a host without DNS to that name simply skips it. */
    if (fp_tcp_level_configure(&c->tcp_level, FP_DEFAULT_TCP_NAT_PROBE) < 0)
        fp_tcp_level_configure(&c->tcp_level, NULL);
    return FASTP2P_OK;
}/* Parses one "host:port" entry into slot `count`. Returns 0 on success. */
static int stun_entry(fastp2p_client *c, const char *text, int count) {
    size_t length = strlen(text);
    if (!length || length >= sizeof(c->stun_host[0]))
        return -1;
    uint64_t port = 3478;
    size_t host_length = length;
    /* "host:port"; a bracketed or bare v6 literal keeps its colons. */
    const char *colon = strrchr(text, ':');
    if (colon && !strchr(text, '[') && strchr(text, ':') == colon) {
        uint64_t parsed = 0;
        if (!*++colon)
            return -1;
        for (const char *p = colon; *p; ++p) {
            if (*p < '0' || *p > '9')
                return -1;
            parsed = parsed * 10 + (uint64_t)(*p - '0');
            if (parsed > 65535)
                return -1;
        }
        if (!parsed)
            return -1;
        port = parsed;
        host_length = (size_t)(colon - 1 - text);
    }
    if (!host_length || host_length >= sizeof(c->stun_host[0]))
        return -1;
    memcpy(c->stun_host[count], text, host_length);
    c->stun_host[count][host_length] = 0;
    /* A bracketed v6 literal is written [addr] on the wire of the config. */
    if (c->stun_host[count][0] == '[') {
        size_t inner = strlen(c->stun_host[count]);
        if (inner < 3 || c->stun_host[count][inner - 1] != ']')
            return -1;
        memmove(c->stun_host[count], c->stun_host[count] + 1, inner - 2);
        c->stun_host[count][inner - 2] = 0;
    }
    c->stun_port[count] = (uint16_t)port;
    return 0;
}int fp_client_stun_config(fastp2p_client *c, json_object *servers) {
    if (!c)
        return FASTP2P_OK;
    /* No key at all falls back to the built-in servers, so a node measures its NAT
     * without any per-machine configuration. An empty array is an explicit opt-out
     * for operators who do not want the client to contact anything. */
    if (!servers) {
        /* The built-in list, in order: our own witness first, then the public ones. An entry the
         * parser refuses is skipped rather than costing the whole list. */
        int count = 0;
        for (unsigned i = 0; i < FP_DEFAULT_STUN_SERVERS_COUNT; ++i) {
            if (!stun_entry(c, FP_DEFAULT_STUN_SERVERS[i], count))
                ++count;
        }
        c->stun_count = count;
        c->stun.scan = 0;
        c->stun.scan_at = 0;
        c->stun.scanning = 0;
        c->stun.scan_done = 0;
        udp_stun_resolve_reset(c, 0);
        return count ? FASTP2P_OK : FASTP2P_EINVAL;
    }
    if (!json_object_is_type(servers, json_type_array) ||
        json_object_array_length(servers) > FP_STUN_MAX_SERVERS)
        return FASTP2P_EINVAL;
    int count = 0;
    for (size_t i = 0; i < json_object_array_length(servers); ++i) {
        json_object *item = json_object_array_get_idx(servers, i);
        if (!json_object_is_type(item, json_type_string))
            return FASTP2P_EINVAL;
        if (stun_entry(c, json_object_get_string(item), count))
            return FASTP2P_EINVAL;
        ++count;
    }
    c->stun_count = count;
    c->stun.scan = 0;
    c->stun.scan_at = 0;
    c->stun.scanning = 0;
    c->stun.scan_done = 0;
    udp_stun_resolve_reset(c, 0);
    return FASTP2P_OK;
}

/* Same IP, ignoring the port: the STUN filtering test asks whether the peer
 * address changed at all, which is independent of the port it changed to. */
static int same_ip(const op_addr *a, const op_addr *b) {
    op_addr x = *a, y = *b;
    op_addr_normalize(&x);
    op_addr_normalize(&y);
    if (op_addr_family(&x) != op_addr_family(&y))
        return 0;
    if (op_addr_family(&x) == AF_INET)
        return x.u.in.sin_addr.s_addr == y.u.in.sin_addr.s_addr;
    if (op_addr_family(&x) == AF_INET6)
        return !memcmp(&x.u.in6.sin6_addr, &y.u.in6.sin6_addr, sizeof(x.u.in6.sin6_addr));
    return 0;
}
static void nat_stun_send(fastp2p_client *c) {
    nat_stun *s = &c->stun;
    if (s->server >= s->count || s->fd < 0)
        return;
    for (int i = 0; i < FP_STUN_NONCE; ++i)
        s->tid[i] = (uint8_t)random_id();
    uint8_t request[64];
    size_t length = fp_stun_request(request, sizeof(request), s->tid, s->phase == 3,
                                    s->phase == 2);
    if (length)
        (void)op_sendto(s->fd, request, length, MSG_DONTWAIT, &s->addr[s->server].u.sa,
                        s->addr[s->server].len);
    s->deadline = mono() + 1200 * MS;
}
static void nat_filter_record(nat_filter *filter, int level, uint64_t now) {
    filter->level = level;
    filter->measured_at = level ? now : 0;
    filter->next_at = now + (level ? NAT_FILTER_REFRESH : NAT_FILTER_RETRY);
}
static int nat_filter_level(const nat_filter *filter, uint64_t now) {
    return now - filter->measured_at < NAT_FILTER_MAX_AGE ? filter->level : 0;
}
/* A listening socket is bound to the wildcard address, so its own endpoint says
 * nothing about which address the outside world sees. Treat that as unknown rather
 * than as a difference: the port is still the evidence this comparison needs. */
static int addr_is_unspecified(const op_addr *a) {
    op_addr copy = *a;
    op_addr_normalize(&copy);
    if (op_addr_family(&copy) == AF_INET)
        return copy.u.in.sin_addr.s_addr == 0;
    if (op_addr_family(&copy) == AF_INET6) {
        static const uint8_t zero[16] = {0};
        return !memcmp(&copy.u.in6.sin6_addr, zero, sizeof(zero));
    }
    return 0;
}
/* A listening socket is wildcard-bound, so the address half of "did anything get
 * translated" has to come from the interface addresses the client already knows.
 * Comparing only the port would call a port-preserving NAT "no NAT" and mislabel a
 * filtered private host as an open one. */
static int mapped_is_local_address(const fastp2p_client *c, const op_addr *mapped) {
    for (int family = 0; family < OP_FAM_COUNT; ++family) {
        const char *text = c->local_ip[family];
        if (!text[0])
            continue;
        op_addr local;
        if (op_addr_from_text(&local, text, 0))
            continue;
        if (op_addr_family(&local) != op_addr_family(mapped))
            continue;
        if (same_ip(&local, mapped))
            return 1;
    }
    return 0;
}
static void nat_stun_finish(fastp2p_client *c, uint64_t now) {
    nat_stun *s = &c->stun;
    /* Read the local endpoint before closing: when the server reports exactly the
     * address we sent from, there is no NAT in the path at all, and calling that
     * a full-cone NAT would be wrong. */
    char local_text[OP_ADDR_TEXT] = "", mapped_text[OP_ADDR_TEXT] = "";
    if (s->fd >= 0 && s->mapped_seen && !s->no_nat) {
        op_addr local;
        op_addr_text(&s->mapped, mapped_text, sizeof(mapped_text));
        memset(&local, 0, sizeof(local));
        if (!op_addr_socketname(s->fd, &local) &&
            op_addr_family(&local) == op_addr_family(&s->mapped) &&
            op_addr_port(&local) == op_addr_port(&s->mapped) &&
            (addr_is_unspecified(&local) ? mapped_is_local_address(c, &s->mapped)
                                          : same_ip(&local, &s->mapped)))
            s->no_nat = 1;
        op_addr_text(&local, local_text, sizeof(local_text));
    }
    if (s->fd >= 0 && !s->shared)
        op_close(s->fd);
    s->shared = 0;
    s->fd = -1;
    s->phase = 0;
    /* A later attempt (a new session, a changed list) walks the witnesses again. */
    s->scan = 0;
    s->scan_at = 0;
    s->scanning = 0;
    s->scan_done = 0;
    /* Same mapping from every destination -> cone; anything else is a
     * per-destination mapping, which is symmetric by definition.
     *
     * The cone variants are only separated when the servers actually proved
     * they implement the filtering extension: a reply from a different source,
     * or an advertised OTHER-ADDRESS. Otherwise a missing reply is just as
     * likely to mean "server ignored the attribute", and reporting NAT3 there
     * would turn a full-cone network into a false "port restricted". */
    int port_evidence = s->port_supported;
    int ip_evidence = s->ip_supported;
    int level;
    if (!s->mapped_seen)
        level = 0;
    else if (s->no_nat)
        /* No translation, so the "levels" describe the host firewall instead:
         * reachable from elsewhere is an open internet host, and a path that
         * answers nothing is a symmetric UDP firewall (RFC 3489). */
        level = (s->port_changed || s->ip_changed) ? 6 : (port_evidence ? 7 : 0);
    else if (!s->mapped_same)
        level = 4;
    else if (s->ip_changed)
        level = 1;
    else if (s->port_changed)
        /* Another port got through, so not port-restricted. Whether a stranger
         * address would also be accepted is only known if one was probed. */
        level = ip_evidence ? 2 : 5;
    else
        level = port_evidence ? 3 : 5;
    /* The mapping probe is the only other writer of c->ip, and it never runs in a
     * family the gateway is unreachable in - on a host whose IPv4 gateway route is
     * filtered, c->ip stayed 0.0.0.0 and every tunnel answer published that as the
     * address to dial. STUN measured the same mapping independently: keep it. */
    if (s->mapped_seen && addr_text_set(c->ip[OP_FAM_V4]) == 0) {
        char observed[OP_ADDR_TEXT];
        if (!op_addr_text(&s->mapped, observed, sizeof(observed)) &&
            address_of_family(observed, OP_FAM_V4))
            snprintf(c->ip[OP_FAM_V4], OP_ADDR_TEXT, "%s", observed);
    }
    nat_filter_record(&c->udp_filter, level == 5 ? 0 : level, now);
    /* The registry only learns the level when it is told: a login before the probe
     * finishes carries the previous value, so publish the verdict as soon as there
     * is one. Otherwise a host that is open reads as unknown until its next login. */
    if (c->ws && c->login_ok)
        report_nat(c);
    {
        char message[320];
        snprintf(message, sizeof(message),
"STUN NAT level: %d (mapping %s, other port %s, other address %s; "
                 "server honours change-request: port %s, address %s; "
                 "local %s mapped %s no_nat %d)",
                 level, !s->mapped_seen ? "unmeasured" : s->mapped_same ? "stable" : "per-destination",
                 s->port_changed ? "answered" : "no reply",
                 s->ip_changed ? "answered" : "no reply", port_evidence ? "yes" : "unknown",
                 ip_evidence ? "yes" : "unknown",
                 local_text, mapped_text, s->no_nat);
        emit(c, FASTP2P_EVENT_TUNNEL, 0, 0, message);
    }
    if (c->ws && c->login_ok)
        report_nat(c);
}
static void nat_stun_start(fastp2p_client *c, uint64_t now) {
    nat_stun *s = &c->stun;
    if (s->phase || !c->stun_count || !c->ws || !c->login_ok ||
        /* The probe measures this host's IPv4 mapping, which the STUN servers
         * answer independently of the address family the control connection uses:
         * tying it to the gateway family skipped the measurement on a v6-only path
         * and reported an open host as "unknown". A host without IPv4 simply gets
         * no reply, which leaves the verdict undetermined as before. */
        now < c->udp_filter.next_at)
        return;
    if (c->nat[OP_FAM_V4].type != NAT_CONE && c->nat[OP_FAM_V4].type != NAT_UNKNOWN)
        return; /* symmetric is already NAT4, no stranger test needed */
    if (!s->scanning && !s->scan_done) {
        *s = (nat_stun){.fd = -1, .mapped_same = 1};
        s->scanning = 1;
    }
    if (s->scanning) {
        udp_stun_resolve_start(c);
        udp_stun_resolve_drain(c);
        if (c->udp_resolver) {
            if (c->stun_resolve_pending > 0)
                return;
            s->count = 0;
            for (int i = 0; i < c->stun_count && i < FP_STUN_MAX_SERVERS && s->count < FP_STUN_MAX_SERVERS; ++i) {
                if (c->stun_resolve_state[i] == 1)
                    s->addr[s->count++] = c->stun_resolved[i];
            }
            s->scanning = 0;
            s->scan_done = 1;
        } else {
            /* Fallback when no worker thread is available: one lookup per call, spaced out. */
            if (now < s->scan_at)
                return;
            if ((int)s->scan >= c->stun_count) {
                s->scanning = 0;
                s->scan_done = 1;
            } else {
                op_addr address;
                uint64_t started = op_monotonic_ns();
                if ((resolve_any_families(c->stun_host[s->scan], c->stun_port[s->scan], FAM_V4, &address,
                                          NULL) & FAM_V4) &&
                    s->count < FP_STUN_MAX_SERVERS)
                    s->addr[s->count++] = address;
                ++s->scan;
                uint64_t spent = op_monotonic_ns() - started;
                uint64_t wait = spent > UDP_WITNESS_INTERVAL ? spent : UDP_WITNESS_INTERVAL;
                s->scan_at = now + wait;
                return;
            }
        }
    }
    if (!s->count) {
        nat_stun_finish(c, mono());
        return;
    }
    /* Now that a server address exists, ask the kernel which source address it
     * would use towards it: with an IPv6-only control path local_ip[v4] is
     * otherwise empty and the open-host comparison has nothing to compare. */
    if (!addr_text_set(c->local_ip[OP_FAM_V4])) {
        op_socket probe = socket_bound(1, NULL, 0, 0);
        if (probe >= 0) {
            if (!op_connect(probe, &s->addr[0].u.sa, s->addr[0].len)) {
                op_addr source;
                memset(&source, 0, sizeof(source));
                if (!op_addr_socketname(probe, &source) && op_addr_family(&source) == AF_INET)
                    op_addr_text(&source, c->local_ip[OP_FAM_V4], sizeof(c->local_ip[OP_FAM_V4]));
            }
            op_close(probe);
        }
    }
    s->server = 0;
    s->phase = 1;
    /* A listener on public_port already owns the mapping the operator forwards, so
     * probe from that socket: classifying an ephemeral port would describe a port no
     * firewall rule can name, and the verdict would be about the wrong mapping. */
    if (c->udp_listener[OP_FAM_V4] >= 0) {
        s->fd = c->udp_listener[OP_FAM_V4];
        s->shared = 1;
    } else {
        s->fd = socket_bound(1, NULL, 0, 0);
    }
    if (s->fd < 0) {
        nat_stun_finish(c, mono());
        return;
    }
    nat_stun_send(c);
}
/* A reply is handed in by whoever owns the socket: the probe reads its own socket
 * when it has one, and the peer listener passes replies over when the probe borrowed
 * it, which is the case whenever a listener owns public_port. Returns 1 when the
 * datagram was a matching reply. */
static int stun_v4_routable(const op_addr *a) {
    if (!a || op_addr_family(a) != AF_INET)
        return 0;
    uint32_t ip = ntohl(a->u.in.sin_addr.s_addr);
    unsigned b0 = ip >> 24, b1 = (ip >> 16) & 255u;
    if (b0 == 0 || b0 == 10 || b0 == 127 || b0 >= 224)
        return 0;
    if (b0 == 100 && b1 >= 64 && b1 <= 127)
        return 0;
    if (b0 == 169 && b1 == 254)
        return 0;
    if (b0 == 172 && b1 >= 16 && b1 <= 31)
        return 0;
    if (b0 == 192 && b1 == 168)
        return 0;
    return 1;
}
static int nat_stun_input(fastp2p_client *c, const uint8_t *data, size_t length,
                          const op_addr *from, uint64_t now) {
    nat_stun *s = &c->stun;
    fp_stun_mapped mapped;
    if (!fp_stun_response(data, length, s->tid, &mapped) || !mapped.valid)
        return 0;
    if (s->phase == 1) {
        if (mapped.has_alternate && op_addr_family(&mapped.alternate) == AF_INET &&
            (!stun_v4_routable(&s->addr[s->server]) || stun_v4_routable(&mapped.alternate))) {
            /* Only the address or port actually offered by the server can be
             * used to interpret a missing filtering reply; ignore cloud-NAT
             * servers that advertise an RFC1918 VPC address as OTHER-ADDRESS. */
            s->ip_supported |= !same_ip(&mapped.alternate, &s->addr[s->server]);
            s->port_supported |= op_addr_port(&mapped.alternate) != op_addr_port(&s->addr[s->server]);
        }
        if (!s->mapped_seen) {
            op_addr_copy(&s->mapped, &mapped.address);
            s->mapped_seen = 1;
            /* A symmetric NAT changes the mapped *port* per destination, so the
             * comparison has to include it - op_addr_equal deliberately compares
             * endpoints without the port. */
        } else if (!same_ip(&mapped.address, &s->mapped) ||
                   op_addr_port(&mapped.address) != op_addr_port(&s->mapped)) {
            s->mapped_same = 0;
        }
    }
    /* The reply's source is the evidence, not the payload. Address and port are
     * judged separately: a CHANGE-REQUEST answer may come from another address,
     * another port, or both. */
    if (s->phase != 1 && op_addr_family(from) == op_addr_family(&s->addr[s->server])) {
        if (op_addr_port(from) != op_addr_port(&s->addr[s->server])) {
            s->port_changed = 1;
            s->port_supported = 1;
        }
        if (!same_ip(from, &s->addr[s->server])) {
            s->ip_changed = 1;
            s->ip_supported = 1;
        }
    }
    /* Advance to the next variant, and to the next server once this one has
     * answered all three: the cross-server comparison is what separates cone from
     * symmetric. */
    ++s->phase;
    if (s->phase > 3) {
        ++s->server;
        s->phase = 1;
    }
    if (s->server >= s->count) {
        nat_stun_finish(c, now);
        return 1;
    }
    s->retried = 0;
    nat_stun_send(c);
    return 1;
}
static void nat_stun_step(fastp2p_client *c, uint64_t now) {
    nat_stun *s = &c->stun;
    if (!s->phase)
        return;
    if (s->fd >= 0 && !s->shared) {
        uint8_t data[1024];
        op_addr from;
        memset(&from, 0, sizeof(from));
        from.len = (op_socklen)sizeof(from.u.storage);
        op_ssize received =
            op_recvfrom(s->fd, data, sizeof(data), MSG_DONTWAIT, &from.u.sa, &from.len);
        if (received > 0 && nat_stun_input(c, data, (size_t)received, &from, now))
            return;
    }
    if (now < s->deadline)
        return;
    /* Retry this phase once before reading anything into its silence: at startup
     * the first datagram is the one most likely to be lost, and losing it would
     * cost the mapping that the whole verdict depends on. */
    /* The mapping phase gets two retries: everything else is derived from it, and a
     * NAT that has just seen a new client can drop the first couple of datagrams
     * while it creates the state. A filtered reply is still information, so the
     * other phases only try once more. */
    if (s->retried < (s->phase == 1 ? 2 : 1)) {
        ++s->retried;
        nat_stun_send(c);
        return;
    }
    /* Move on: a missing reply is itself information (that variant was filtered
     * out), and the next server or phase may still answer. */
    s->retried = 0;
    /* A server that missed the initial binding cannot measure filtering. */
    if (s->phase == 1 || s->phase == 3) {
        ++s->server;
        s->phase = 1;
    } else
        ++s->phase;
    if (s->server >= s->count) {
        nat_stun_finish(c, now);
        return;
    }
    nat_stun_send(c);
}
/* NAT level combines the mapping and filtering observations. 5 denotes a
 * cone-shaped mapping whose filtering has yet to be measured. */
/* TCP level: the mapping settles symmetric, the callback probe settles the cones. */
static int tcp_nat_level(const fastp2p_client *c) {
    const fp_tcp_family *k = &c->tcp_nat.family[OP_FAM_V4];
    if (k->type == FP_NAT_DEPENDENT)
        return 4;
    /* Nothing is translated means there is no filtering level to describe either.
     * The same evidence the UDP path uses settles it - the mapped address equals one
     * of our interface addresses - and unlike the callback probe it does not depend
     * on a server that dials back, which a plain STUN server never does. */
    if (k->type == FP_NAT_STABLE && k->samples && mapped_is_local_address(c, &k->mapped[0]))
        return 6;
    /* The TCP mapping probe needs a reachable echo server. When it never got a
     * sample - the IPv4 rendezvous is unreachable from this host - the UDP verdict
     * still says whether the interface itself is translated, and TCP shares it. */
    /* The UDP verdict describes the same interface: no translation at all (6) or
     * no translation with a filtering firewall (7) both mean TCP shares that path
     * and its "level" would describe a firewall rule, not a NAT mapping. */
    int udp_level = nat_filter_level(&c->udp_filter, mono());
    if (udp_level == 6 || udp_level == 7)
        return udp_level;
    return nat_filter_level(&c->tcp_filter, mono());
}
static int nat_level(const fastp2p_client *c) {
    const nat_discovery *n = &c->nat[OP_FAM_V4];
    if (n->type == NAT_UNKNOWN) {
        /* The gateway probe only settles the mapping when its IPv4 rendezvous is
         * reachable. A host on an IPv6-only path, or behind a carrier that drops
         * that route, still has a measurable translation: STUN reports the same
         * mapping from an outside observer, including "no translation at all" for
         * a host whose NIC carries the public address. Reporting "unknown" there
         * hid a perfectly open host, so fall back to the STUN verdict. */
        return nat_filter_level(&c->udp_filter, mono());
    }
    if (n->type != NAT_CONE)
        return 4;
    /* An external STUN observer settles it without needing a second node. Levels
     * 6 and 7 mean "no NAT in the path": 6 is an open host, 7 a symmetric UDP
     * firewall, and both are decided from the local-versus-mapped comparison. */
    int level = nat_filter_level(&c->udp_filter, mono());
    if (level)
        return level;
    /* Without a STUN verdict the mapping still proves "cone", but which
     * cone variant it is stays unmeasured rather than guessed. */
    return 5;
}
/* 1 when this host can originate traffic of `family` toward the gateway. A
 * connect() on a bare UDP socket makes the kernel pick a source address and
 * fails with ENETUNREACH/EHOSTUNREACH when the family has no working path.
 * A successful connect is not enough on its own: a host with an IPv6 default
 * route but no global address still "succeeds", because the kernel picks a
 * link-local source that can never reach a global destination. Such a family is
 * reported unusable here, otherwise every v6 attempt would hang until timeout. */
static int local_family_routable(const op_addr *gateway, int family, char source[OP_ADDR_TEXT]) {
    source[0] = 0;
    if (!gateway || !gateway->len || op_family_index(op_addr_family(gateway)) != family)
        return 0;
    op_socket fd = op_socket_open(op_index_family(family), SOCK_DGRAM, 0);
    if (fd < 0)
        return 0;
    int usable = op_connect(fd, &gateway->u.sa, gateway->len) == 0;
    if (usable) {
        op_addr local;
        usable = !op_addr_socketname(fd, &local) && !op_addr_text(&local, source, OP_ADDR_TEXT);
        if (usable && family == OP_FAM_V6)
            usable = !IN6_IS_ADDR_LINKLOCAL(&local.u.in6.sin6_addr) &&
                     !IN6_IS_ADDR_UNSPECIFIED(&local.u.in6.sin6_addr);
        else if (usable)
            usable = local.u.in.sin_addr.s_addr != 0;
    }
    op_close(fd);
    if (!usable)
        source[0] = 0;
    return usable;
}
/* Recompute which families this host can actually use toward the gateway. Called
 * at start and again before every connection attempt: a service that starts
 * before IPv6 is usable would otherwise advertise IPv4-only for its whole
 * lifetime, and a host that loses a family would keep claiming it. */
static int refresh_families(fastp2p_client *c) {
    /* A public destination per family, used only for a route lookup (connect() on a
     * UDP socket sends nothing). This is what a data-plane peer would need, and it
     * is deliberately not the gateway: publishing the gateway-reachable set made a
     * host whose IPv4 gateway route is filtered advertise IPv6 only, so every
     * IPv4 peer had no family in common and fell back to the relay. */
    static const char *probe_text[OP_FAM_COUNT] = {"8.8.8.8", "2001:4860:4860::8888"};
    int wanted = 0;
    for (int family = 0; family < OP_FAM_COUNT; ++family) {
        if (local_family_routable(&c->gateway_addr[family], family, c->local_ip[family])) {
            wanted |= family_bit(family);
            continue;
        }
        op_addr probe;
        memset(&probe, 0, sizeof(probe));
        if (op_addr_from_text(&probe, probe_text[family], 53) == 0 &&
            local_family_routable(&probe, family, c->local_ip[family]))
            wanted |= family_bit(family);
    }
    if (!wanted)
        /* Nothing verified at all: keep the family the name resolved to so the
         * client still attempts the historical path instead of refusing to run. */
        wanted = (c->gateway_families & FAM_V4) ? FAM_V4 : FAM_V6;
    c->families_wanted = wanted;
    return wanted;
}
/* Drop every NAT measurement and start the ladder again. The mapping class, the filter
 * levels and the TCP mapping all describe one path, so a host that changes path - a
 * laptop moving from Wi-Fi to a mobile network - has to measure all of them again.
 * Tunnels are left alone: the next punch round reads the new values, and resetting them
 * here would drop a link that is still usable. */
/* A hop is in flight: the ladder is about to share the peer port with packet traffic
 * and, on a per-destination NAT, every extra destination perturbs the port sequence
 * the classification reads. Wait for a quiet moment instead. */
static int punch_in_flight(const fastp2p_client *c) {
    for (int i = 0; i < NT; ++i) {
        switch (c->tunnels[i].state) {
        case T_PROBE:
        case T_TCP_SAMPLE:
        case T_UDP_SAMPLE:
        case T_TIME:
        case T_TCP_CONNECT:
        case T_TCP_DIRECT_CONNECT:
        case T_PUNCH:
        case T_UDP_DIRECT:
            return 1;
        default:
            break;
        }
    }
    return 0;
}
static void udp_pool_probe_close(fastp2p_client *c) {
    if (!c || !c->udp_pool_probe_active)
        return;
    if (c->udp_pool_probe_fd >= 0) {
        op_close(c->udp_pool_probe_fd);
        c->udp_pool_probe_fd = -1;
    }
    c->udp_pool_probe_active = 0;
}
static void udp_pool_probe_start(fastp2p_client *c, uint64_t now) {
    if (!c || !family_wanted(c, OP_FAM_V4))
        return;
    udp_pool_probe_close(c);
    udp_stun_resolve_drain(c);
    op_addr targets[FP_TCP_PROBE_MAX];
    unsigned nt = 0;
    const fp_tcp_family *cat = &c->tcp_nat.family[OP_FAM_V4];
    if (cat->collected) {
        for (unsigned i = 0; i < cat->samples && i < FP_TCP_PROBE_MAX && nt < FP_TCP_PROBE_MAX; ++i) {
            op_addr dst = cat->target_used[i];
            uint16_t dport = op_addr_port(&dst);
            if (op_addr_family(&dst) != AF_INET || !dport || dport == 27180 || dport == 27181)
                continue;
            if (same_ip(&dst, &c->gateway_addr[OP_FAM_V4]))
                continue;
            int dup = 0;
            for (unsigned k = 0; k < nt; ++k)
                if (same_ip(&targets[k], &dst)) {
                    dup = 1;
                    break;
                }
            if (!dup)
                targets[nt++] = dst;
        }
    }
    for (int i = 0; i < c->stun_count && i < FP_STUN_MAX_SERVERS && nt < FP_TCP_PROBE_MAX; ++i) {
        if (c->stun_resolve_state[i] != 1 || op_addr_family(&c->stun_resolved[i]) != AF_INET)
            continue;
        op_addr dst = c->stun_resolved[i];
        if (!op_addr_port(&dst) || same_ip(&dst, &c->gateway_addr[OP_FAM_V4]))
            continue;
        int dup = 0;
        for (unsigned k = 0; k < nt; ++k)
            if (same_ip(&targets[k], &dst)) {
                dup = 1;
                break;
            }
        if (!dup)
            targets[nt++] = dst;
    }
    if (nt < 2u)
        return;
    op_socket fd = socket_bound(1, source_text(c, OP_FAM_V4), 0, 0);
    if (fd < 0)
        return;
    c->udp_pool_probe_local_port = socket_port(fd);
    c->udp_pool_probe_count = 0;
    memset(c->udp_pool_probe_done, 0, sizeof(c->udp_pool_probe_done));
    memset(c->udp_pool_probe_mapped, 0, sizeof(c->udp_pool_probe_mapped));
    for (unsigned i = 0; i < nt && c->udp_pool_probe_count < FP_TCP_PROBE_MAX; ++i) {
        unsigned pi = c->udp_pool_probe_count;
        for (int k = 0; k < FP_STUN_NONCE; ++k)
            c->udp_pool_probe_tid[pi][k] = (uint8_t)random_id();
        uint8_t req[64];
        size_t rlen = fp_stun_request(req, sizeof(req), c->udp_pool_probe_tid[pi], 0, 0);
        if (!rlen)
            continue;
        if (op_sendto(fd, req, rlen, MSG_DONTWAIT, &targets[i].u.sa, targets[i].len) < 0)
            continue;
        c->udp_pool_probe_targets[pi] = targets[i];
        ++c->udp_pool_probe_count;
    }
    if (!c->udp_pool_probe_count) {
        op_close(fd);
        return;
    }
    c->udp_pool_probe_fd = fd;
    c->udp_pool_probe_active = 1;
    c->udp_pool_probe_deadline = now + 500 * MS;
    char note[128];
    snprintf(note, sizeof(note), "UDP mapping probe: querying %u STUN witnesses",
             c->udp_pool_probe_count);
    emit(c, FASTP2P_EVENT_TUNNEL, 0, 0, note);
}
static void udp_pool_probe_tick(fastp2p_client *c, uint64_t now) {
    if (!c || !c->udp_pool_probe_active || c->udp_pool_probe_fd < 0)
        return;
    for (int r = 0; r < 32; ++r) {
        uint8_t buf[1024];
        op_addr from = {0};
        from.len = (op_socklen)sizeof(from.u.storage);
        op_ssize n = op_recvfrom(c->udp_pool_probe_fd, buf, sizeof(buf), MSG_DONTWAIT,
                                 &from.u.sa, &from.len);
        if (n < 0)
            break;
        for (unsigned p = 0; p < c->udp_pool_probe_count; ++p) {
            if (c->udp_pool_probe_done[p])
                continue;
            fp_stun_mapped mapped;
            if (!fp_stun_response(buf, (size_t)n, c->udp_pool_probe_tid[p], &mapped) ||
                !mapped.valid || op_addr_family(&mapped.address) != AF_INET ||
                !op_addr_port(&mapped.address))
                continue;
            c->udp_pool_probe_done[p] = 1;
            c->udp_pool_probe_mapped[p] = mapped.address;
            break;
        }
    }
    unsigned answered = 0;
    for (unsigned p = 0; p < c->udp_pool_probe_count; ++p)
        if (c->udp_pool_probe_done[p])
            ++answered;
    if (answered < c->udp_pool_probe_count && now < c->udp_pool_probe_deadline)
        return;
    uint16_t saved_probe_lp = c->udp_pool_probe_local_port;
    udp_pool_probe_close(c);
    c->udp_pool_witness_count = 0;
    op_addr unique_ips[TCP_POOL_ADDR_MAX];
    unsigned ip_count = 0;
    if (c->nat[OP_FAM_V4].observed.len && op_addr_family(&c->nat[OP_FAM_V4].observed) == AF_INET) {
        unique_ips[ip_count] = c->nat[OP_FAM_V4].observed;
        op_addr_set_port(&unique_ips[ip_count], 0);
        ++ip_count;
    }
    op_addr ans_mapped[FP_TCP_PROBE_MAX];
    unsigned n_ans = 0;
    for (unsigned p = 0; p < c->udp_pool_probe_count; ++p) {
        if (!c->udp_pool_probe_done[p])
            continue;
        char via[OP_ADDR_TEXT], seen[OP_ADDR_TEXT], note[256];
        op_addr_text(&c->udp_pool_probe_targets[p], via, sizeof(via));
        op_addr_text(&c->udp_pool_probe_mapped[p], seen, sizeof(seen));
        snprintf(note, sizeof(note), "UDP mapping via %s:%u -> %s:%u",
                 via, (unsigned)op_addr_port(&c->udp_pool_probe_targets[p]),
                 seen, (unsigned)op_addr_port(&c->udp_pool_probe_mapped[p]));
        emit(c, FASTP2P_EVENT_TUNNEL, 0, 0, note);
        if (c->udp_pool_witness_count < FP_TCP_PROBE_MAX) {
            unsigned wi = c->udp_pool_witness_count++;
            c->udp_pool_witnesses[wi] = c->udp_pool_probe_targets[p];
            c->udp_pool_witness_mapped[wi] = c->udp_pool_probe_mapped[p];
        }
        ans_mapped[n_ans++] = c->udp_pool_probe_mapped[p];
        unsigned k;
        for (k = 0; k < ip_count; ++k)
            if (same_host(&unique_ips[k], &c->udp_pool_probe_mapped[p]))
                break;
        if (k == ip_count && ip_count < TCP_POOL_ADDR_MAX) {
            unique_ips[ip_count] = c->udp_pool_probe_mapped[p];
            op_addr_set_port(&unique_ips[ip_count], 0);
            ++ip_count;
        }
    }
    if (c->udp_pool_witness_count > 0) {
        c->udp_pool_witness_local_port = saved_probe_lp;
        c->udp_pool_witness_at = now ? now : 1;
    }
    {
        char summary[192];
        snprintf(summary, sizeof(summary),
                 "UDP NAT IP pool (IPv4): %u public IP(s) across %u/%u STUN witnesses",
                 ip_count, n_ans, c->udp_pool_probe_count);
        emit(c, FASTP2P_EVENT_TUNNEL, 0, 0, summary);
    }
    if (ip_count >= 2u && n_ans > 0u) {
        tcp_blades_update_ex(c->udp_blades, &c->udp_blade_count, ans_mapped, n_ans,
                             saved_probe_lp, now);
        c->nat[OP_FAM_V4].addr_dep = 1;
        c->nat[OP_FAM_V4].type = NAT_HARD_SYM;
        if (c->ws_connected && c->login_ok)
            report_nat(c);
    } else if (ip_count == 1u && n_ans >= 2u) {
        uint16_t pool_cl[FP_TCP_PROBE_MAX] = {0};
        uint16_t pool_cl_min[FP_TCP_PROBE_MAX] = {0};
        uint16_t pool_cl_max[FP_TCP_PROBE_MAX] = {0};
        unsigned pool_cl_cnt[FP_TCP_PROBE_MAX] = {0};
        unsigned pool_n_cl = 0;
        uint16_t min_mp = 65535u, max_mp = 0u;
        for (unsigned i = 0; i < n_ans; ++i) {
            uint16_t mp = op_addr_port(&ans_mapped[i]);
            if (mp < 1024u)
                continue;
            if (mp < min_mp)
                min_mp = mp;
            if (mp > max_mp)
                max_mp = mp;
            int seen_cl = 0;
            for (unsigned k = 0; k < pool_n_cl; ++k) {
                if (abs((int)mp - (int)pool_cl[k]) <= 512) {
                    pool_cl[k] = mp;
                    if (mp < pool_cl_min[k])
                        pool_cl_min[k] = mp;
                    if (mp > pool_cl_max[k])
                        pool_cl_max[k] = mp;
                    ++pool_cl_cnt[k];
                    seen_cl = 1;
                    break;
                }
            }
            if (!seen_cl && pool_n_cl < FP_TCP_PROBE_MAX) {
                pool_cl_cnt[pool_n_cl] = 1u;
                pool_cl_min[pool_n_cl] = mp;
                pool_cl_max[pool_n_cl] = mp;
                pool_cl[pool_n_cl++] = mp;
            }
        }
        unsigned multi_witness_cl = 0;
        unsigned singleton_cl = 0;
        unsigned stepping_cl = 0;
        unsigned static_multi_cl = 0;
        for (unsigned k = 0; k < pool_n_cl; ++k) {
            if (pool_cl_cnt[k] >= 2u) {
                ++multi_witness_cl;
                if (pool_cl_max[k] > pool_cl_min[k])
                    ++stepping_cl;
                else
                    ++static_multi_cl;
            } else if (pool_cl_cnt[k] == 1u)
                ++singleton_cl;
        }
        int is_split_eim = (pool_n_cl >= 2u && pool_n_cl <= 4u &&
                            stepping_cl == 0u &&
                            static_multi_cl >= (pool_n_cl >= 3u ? 2u : 1u) &&
                            singleton_cl <= 1u &&
                            n_ans >= pool_n_cl + 3u);
        unsigned obs_extra = 0;
        uint16_t obs_mp = op_addr_port(&c->nat[OP_FAM_V4].observed);
        if (obs_mp >= 1024u && pool_n_cl > 0u) {
            int near_cl = 0;
            for (unsigned k = 0; k < pool_n_cl; ++k)
                if (abs((int)obs_mp - (int)pool_cl[k]) <= 1024) {
                    near_cl = 1;
                    break;
                }
            if (!near_cl)
                obs_extra = 1u;
        }
        unsigned total_pools = pool_n_cl + obs_extra;
        int tcp_says_dest_hashed = 0;
        int tcp_says_multiseq = 0;
        const fp_tcp_family *cat = &c->tcp_nat.family[OP_FAM_V4];
        if (cat->collected && cat->samples >= 5u && cat->type == FP_NAT_DEPENDENT) {
            uint16_t tcp_cl[FP_TCP_PROBE_MAX] = {0};
            unsigned tcp_cl_n = 0;
            uint16_t gw_p0 = 0, gw_p1 = 0;
            for (unsigned ti_s = 0; ti_s < cat->samples && ti_s < FP_TCP_PROBE_MAX; ++ti_s) {
                uint16_t tp = op_addr_port(&cat->mapped[ti_s]);
                if (tp < 1024u)
                    continue;
                uint16_t dp = op_addr_port(&cat->target_used[ti_s]);
                if (dp == 27180u && !gw_p0)
                    gw_p0 = tp;
                else if (dp == 27181u && !gw_p1)
                    gw_p1 = tp;
                int seen_tc = 0;
                for (unsigned k = 0; k < tcp_cl_n; ++k)
                    if (abs((int)tp - (int)tcp_cl[k]) <= 512) {
                        tcp_cl[k] = tp;
                        seen_tc = 1;
                        break;
                    }
                if (!seen_tc && tcp_cl_n < FP_TCP_PROBE_MAX)
                    tcp_cl[tcp_cl_n++] = tp;
            }
            int gw_same_pool = (gw_p0 >= 1024u && gw_p1 >= 1024u && abs((int)gw_p1 - (int)gw_p0) <= 512);
            if (tcp_cl_n >= 6u && !gw_same_pool)
                tcp_says_dest_hashed = 1;
            else if (tcp_cl_n >= 2u && tcp_cl_n <= 5u &&
                     (cat->collected_ips >= 6u || cat->destinations >= 6u) && gw_same_pool)
                tcp_says_multiseq = 1;
        }
        int is_multi_queue_seq = !is_split_eim && !tcp_says_dest_hashed &&
                                 c->nat[OP_FAM_V4].type != NAT_CONE &&
                                 (tcp_says_multiseq ||
                                  (pool_n_cl >= 2u && total_pools <= 4u && multi_witness_cl >= 2u &&
                                   ((singleton_cl == 0u && stepping_cl >= 1u && n_ans >= pool_n_cl + 3u) ||
                                    (singleton_cl == 1u && stepping_cl >= 2u && n_ans >= pool_n_cl + 4u))));
        int full_range_or_cone = max_mp >= 33000u ||
                                 c->nat[OP_FAM_V4].port >= 33000u ||
                                 c->nat[OP_FAM_V4].second >= 33000u ||
                                 c->nat[OP_FAM_V4].port2 >= 33000u ||
                                 c->nat[OP_FAM_V4].dep_port >= 33000u ||
                                 c->nat[OP_FAM_V4].type == NAT_CONE;
        if (is_split_eim) {
            c->udp_split_eim = 1;
            c->udp_split_eim_pools = pool_n_cl;
            c->udp_dest_hashed = 0;
            c->udp_multi_pool_half_seq = 0;
            c->udp_multi_pool_seq = 0;
            c->udp_easy_escalated = 0;
            c->udp_bg_rate = 0;
            memset(c->udp_dq_port, 0, sizeof(c->udp_dq_port));
            memset(c->udp_dq_at, 0, sizeof(c->udp_dq_at));
            c->udp_dq_rate = 0;
            {
                char snote[192];
                snprintf(snote, sizeof(snote),
                         "UDP NAT mapping (IPv4): split-EIM static pool across %u static ports (span %u..%u)",
                         pool_n_cl, (unsigned)min_mp, (unsigned)max_mp);
                emit(c, FASTP2P_EVENT_TUNNEL, 0, 0, snote);
            }
            if (c->nat[OP_FAM_V4].type == NAT_CONE || c->nat[OP_FAM_V4].type == NAT_UNKNOWN) {
                c->nat[OP_FAM_V4].addr_dep = 1;
                c->nat[OP_FAM_V4].type = NAT_HARD_SYM;
                if (c->ws_connected && c->login_ok)
                    report_nat(c);
            }
        } else if (!is_multi_queue_seq && pool_n_cl >= 3u && max_mp > min_mp &&
            (unsigned)(max_mp - min_mp) > 4096u && full_range_or_cone) {
            c->udp_dest_hashed = 1;
            c->udp_multi_pool_half_seq = 0;
            c->udp_multi_pool_seq = 0;
            c->udp_easy_escalated = 1;
            memset(c->udp_dq_port, 0, sizeof(c->udp_dq_port));
            memset(c->udp_dq_at, 0, sizeof(c->udp_dq_at));
            c->udp_dq_rate = 0;
            {
                char hnote[192];
                snprintf(hnote, sizeof(hnote),
                         "UDP NAT mapping (IPv4): destination-hashed across %u port pools (span %u..%u)",
                         pool_n_cl, (unsigned)min_mp, (unsigned)max_mp);
                emit(c, FASTP2P_EVENT_TUNNEL, 0, 0, hnote);
            }
            if (c->nat[OP_FAM_V4].type == NAT_CONE || c->nat[OP_FAM_V4].type == NAT_UNKNOWN) {
                c->nat[OP_FAM_V4].addr_dep = 1;
                c->nat[OP_FAM_V4].type = NAT_HARD_SYM;
                if (c->ws_connected && c->login_ok)
                    report_nat(c);
            }
        } else if (is_multi_queue_seq || c->nat[OP_FAM_V4].udp_addr_only == 1 ||
                   c->nat[OP_FAM_V4].type == NAT_HARD_SYM || (pool_n_cl >= 3u && max_mp < 33000u)) {
            if (pool_n_cl >= 3u && max_mp > min_mp && (unsigned)(max_mp - min_mp) > 4096u &&
                max_mp < 33000u) {
                c->udp_multi_pool_half_seq = 1;
                c->udp_multi_pool_seq = 1;
                c->udp_dq_half = 1;
                char hnote[192];
                snprintf(hnote, sizeof(hnote),
                         "UDP NAT mapping (IPv4): half-range multi-queue sequential across %u queues (span %u..%u)",
                         pool_n_cl, (unsigned)min_mp, (unsigned)max_mp);
                emit(c, FASTP2P_EVENT_TUNNEL, 0, 0, hnote);
            } else if (is_multi_queue_seq) {
                c->udp_multi_pool_seq = 1;
                c->udp_dq_half = min_mp < 32768u ? 2 : 0;
                char hnote[192];
                snprintf(hnote, sizeof(hnote),
                         "UDP NAT mapping (IPv4): multi-queue sequential across %u queues (span %u..%u)",
                         pool_n_cl, (unsigned)min_mp, (unsigned)max_mp);
                emit(c, FASTP2P_EVENT_TUNNEL, 0, 0, hnote);
            }
            char mip[OP_ADDR_TEXT] = "";
            op_addr_text(&ans_mapped[0], mip, sizeof(mip));
            if (mip[0] && strcmp(c->udp_dq_ip, mip)) {
                memset(c->udp_dq_port, 0, sizeof(c->udp_dq_port));
                memset(c->udp_dq_at, 0, sizeof(c->udp_dq_at));
                c->udp_dq_rate = 0;
                if (!c->udp_multi_pool_seq)
                    c->udp_dq_half = 1;
                snprintf(c->udp_dq_ip, sizeof(c->udp_dq_ip), "%s", mip);
            }
            for (unsigned i = 0; i < n_ans; ++i) {
                uint16_t mp = op_addr_port(&ans_mapped[i]);
                if (mp < 1024u)
                    continue;
                if (mp >= 33000u && c->udp_dq_half == 1)
                    c->udp_dq_half = c->udp_multi_pool_seq ? 2 : 0;
                int found = 0;
                for (unsigned q = 0; q < DQ_QUEUE_MAX; ++q) {
                    if (c->udp_dq_port[q] &&
                        tcp_dq_min_dist(mp, c->udp_dq_port[q], c->udp_dq_half) <= 512u) {
                        c->udp_dq_port[q] = mp;
                        c->udp_dq_at[q] = now;
                        found = 1;
                        break;
                    }
                }
                if (!found) {
                    for (unsigned q = 0; q < DQ_QUEUE_MAX; ++q) {
                        if (!c->udp_dq_port[q]) {
                            c->udp_dq_port[q] = mp;
                            c->udp_dq_at[q] = now;
                            break;
                        }
                    }
                }
            }
        }
    }
    if (c->udp_pool_witness_count > 0 && c->ws_connected && c->login_ok &&
        c->udp_pool_witness_at > c->last_udp_telemetry_at)
        report_nat(c);
}
static void near_nat_probe_close(fastp2p_client *c) {
    if (!c || !c->near_nat_active) {
        if (c) {
            c->near_nat_fd = -1;
            c->near_nat_deadline = 0;
        }
        return;
    }
    if (c->near_nat_fd >= 0) {
        op_close(c->near_nat_fd);
        c->near_nat_fd = -1;
    }
    c->near_nat_active = 0;
    c->near_nat_deadline = 0;
}

static void near_nat_probe_tick(fastp2p_client *c, uint64_t now) {
#if defined(__linux__)
    if (!c || c->validate_only || !fastp2p_env_enabled("FASTP2P_NEAR_NAT_PROBE", 1))
        return;
    if (c->near_nat_active && c->near_nat_fd >= 0) {
        for (int r = 0; r < 16; ++r) {
            uint8_t payload[64];
            uint8_t ctrl[256];
            struct sockaddr_in dst_sin;
            memset(&dst_sin, 0, sizeof(dst_sin));
            struct iovec iov = {.iov_base = payload, .iov_len = sizeof(payload)};
            struct msghdr msg;
            memset(&msg, 0, sizeof(msg));
            msg.msg_name = &dst_sin;
            msg.msg_namelen = sizeof(dst_sin);
            msg.msg_iov = &iov;
            msg.msg_iovlen = 1;
            msg.msg_control = ctrl;
            msg.msg_controllen = sizeof(ctrl);
            ssize_t n = recvmsg((int)c->near_nat_fd, &msg, MSG_ERRQUEUE | MSG_DONTWAIT);
            if (n < 0)
                break;
            uint16_t orig_dport = ntohs(dst_sin.sin_port);
            if (orig_dport < 33435u || orig_dport > 33442u)
                continue;
            unsigned hop = (unsigned)(orig_dport - 33434u); /* TTL 1..8 */
            uint64_t sent_ns = c->near_nat_sent_ns[hop - 1u];
            if (!sent_ns || now <= sent_ns)
                continue;
            for (struct cmsghdr *cm = CMSG_FIRSTHDR(&msg); cm; cm = CMSG_NXTHDR(&msg, cm)) {
                if (cm->cmsg_level == SOL_IP && cm->cmsg_type == IP_RECVERR) {
                    const struct sock_extended_err *ee = (const struct sock_extended_err *)CMSG_DATA(cm);
                    if (ee->ee_origin == SO_EE_ORIGIN_ICMP && ee->ee_type == 11) {
                        const struct sockaddr *off = SO_EE_OFFENDER(ee);
                        if (off && off->sa_family == AF_INET) {
                            const struct sockaddr_in *sin = (const struct sockaddr_in *)off;
                            uint32_t hip = ntohl(sin->sin_addr.s_addr);
                            int is_priv = ((hip >> 24) == 10u) ||
                                          (((hip >> 20) & 0xFFFu) == 0xAC1u) ||
                                          (((hip >> 16) & 0xFFFFu) == 0xC0A8u);
                            int is_cgn = ipv4_is_cgnat_host(hip);
                            if (hop >= 1u && hop <= 8u) {
                                if (is_priv || is_cgn) {
                                    c->near_nat_hop_kind[hop - 1u] = 1u;
                                } else {
                                    op_addr off_addr;
                                    memset(&off_addr, 0, sizeof(off_addr));
                                    off_addr.u.in = *sin;
                                    off_addr.len = (op_socklen)sizeof(*sin);
                                    if (public_ipv4(&off_addr) &&
                                        !same_ip(&off_addr, &c->gateway_addr[OP_FAM_V4]))
                                        c->near_nat_hop_kind[hop - 1u] = 2u;
                                }
                            }
                            /* Hard Invariant 3: NEVER write a public router hop into cgn_hop_dist
                             * (used by TCP Opener); track private/CGN -> public transition
                             * separately in cgn_pub_transition_hop as auxiliary telemetry. */
                            for (unsigned th = 2u; th <= 5u; ++th) {
                                if (c->near_nat_hop_kind[th - 1u] == 2u &&
                                    c->near_nat_hop_kind[th - 2u] == 1u) {
                                    c->cgn_pub_transition_hop = (uint8_t)th;
                                    break;
                                }
                            }
                            if (hop >= 2u && (is_priv || is_cgn)) {
                                if (hop > c->cgn_hop_dist) {
                                    c->cgn_hop_dist = (uint8_t)hop;
                                    c->cgn_hop_calibrated = 1u;
                                }
                                uint64_t rtt_ms = (now - sent_ns) / MS;
                                if (rtt_ms >= 1ull && rtt_ms <= 80ull) {
                                    c->near_nat_rtt_samples[c->near_nat_rtt_pos % 3u] = (uint16_t)rtt_ms;
                                    c->near_nat_rtt_pos = (uint8_t)((c->near_nat_rtt_pos + 1u) % 3u);
                                    if (c->near_nat_rtt_count < 3u)
                                        ++c->near_nat_rtt_count;
                                    uint16_t m = c->near_nat_rtt_samples[0];
                                    for (uint8_t k = 1u; k < c->near_nat_rtt_count; ++k)
                                        if (c->near_nat_rtt_samples[k] < m)
                                            m = c->near_nat_rtt_samples[k];
                                    c->near_nat_rtt_min_ms = m;
                                }
                            }
                        }
                    }
                }
            }
        }
        if (now >= c->near_nat_deadline) {
            near_nat_probe_close(c);
            if (c->ws && c->login_ok && (c->cgn_hop_calibrated || c->near_nat_rtt_count >= 3u))
                report_nat(c);
        }
        return;
    }
    if (!c->ws || !c->login_ok || now < c->near_nat_probe_at || punch_in_flight(c))
        return;
    if (!c->gateway_addr[OP_FAM_V4].len || peer_is_local(&c->gateway_addr[OP_FAM_V4])) {
        c->near_nat_probe_at = now + 300 * NS;
        return;
    }
    c->near_nat_probe_at = now + 300 * NS;
    op_socket fd = socket_bound(1, source_text(c, OP_FAM_V4), 0, 0);
    if (fd < 0)
        return;
    int one = 1;
    if (setsockopt((int)fd, SOL_IP, IP_RECVERR, &one, sizeof(one)) != 0) {
        op_close(fd);
        return;
    }
    memset(c->near_nat_sent_ns, 0, sizeof(c->near_nat_sent_ns));
    memset(c->near_nat_hop_kind, 0, sizeof(c->near_nat_hop_kind));
    unsigned max_hop = c->own_e2e_hops >= 10u ? 8u : 6u;
    int sent_any = 0;
    /* Send 3 micro-samples at hop 2 + 1 per hop 1..max_hop on an ephemeral socket. */
    for (unsigned hop = 1u; hop <= max_hop; ++hop) {
        int ttl = (int)hop;
        if (setsockopt((int)fd, IPPROTO_IP, IP_TTL, &ttl, sizeof(ttl)) != 0)
            continue;
        op_addr dst = c->gateway_addr[OP_FAM_V4];
        op_addr_set_port(&dst, (uint16_t)(33434u + hop));
        uint8_t probe[4] = {'F', 'P', '2', (uint8_t)hop};
        unsigned reps = (hop == 2u || hop == 3u) ? 2u : 1u;
        for (unsigned k = 0; k < reps; ++k) {
            if (op_sendto(fd, probe, sizeof(probe), MSG_DONTWAIT, &dst.u.sa, dst.len) >= 0) {
                c->near_nat_sent_ns[hop - 1u] = mono();
                sent_any = 1;
            }
        }
    }
    if (!sent_any) {
        op_close(fd);
        return;
    }
    c->near_nat_fd = fd;
    c->near_nat_active = 1u;
    c->near_nat_deadline = now + 350 * MS;
#else
    (void)c;
    (void)now;
#endif
}

static int nat_remeasure(fastp2p_client *c) {
    if (punch_in_flight(c))
        return 1;
    /* The remembered punch ports belong to the old mapping. */
    memset(c->punch_ports, 0, sizeof(c->punch_ports));
    c->udp_filter = c->tcp_filter = (nat_filter){0};
    c->tcp_level.phase = 0;
    c->tcp_handoff_at = 0;
    c->tcp_nat_reprepare = 2; /* the path changed, not the servers */
    c->tcp_nat_reprepare_at = mono() + TCP_REPREPARE_DELAY_MS * MS;
    c->tcp_cached_step = 0;
    c->tcp_cached_step_at = 0;
    c->tcp_preserve_seen = 0;
    c->tcp_preserve_hits = 0;
    c->udp_prev_port = 0;
    c->udp_prev_at = 0;
    c->udp_prev_server_ms = 0;
    c->udp_prev_self_pkts = 0;
    c->tcp_prev_self_syns = 0;
    c->udp_bg_rate = 0;
    c->udp_easy_escalated = 0;
    c->udp_dest_hashed = 0;
    c->udp_split_eim = 0;
    c->udp_split_eim_pools = 0;
    c->udp_multi_pool_half_seq = 0;
    c->udp_multi_pool_seq = 0;
    c->udp_easy_fail_streak = 0;
    memset(c->udp_dq_port, 0, sizeof(c->udp_dq_port));
    memset(c->udp_dq_at, 0, sizeof(c->udp_dq_at));
    c->udp_dq_rate = 0;
    c->udp_dq_ip[0] = 0;
    memset(c->tcp_dq_port, 0, sizeof(c->tcp_dq_port));
    memset(c->tcp_dq_at, 0, sizeof(c->tcp_dq_at));
    c->tcp_dq_rate = 0;
    c->tcp_dq_ip[0] = 0;
    c->gw_v6_probe_dead_until = 0;
    c->gateway_family_mode = 0;
    c->gateway_fast_fallback = 0;
    c->udp_pool_witness_count = 0;
    c->cgn_hop_calibrated = 0;
    c->cgn_hop_dist = 0;
    c->cgn_pub_transition_hop = 0;
    memset(c->near_nat_hop_kind, 0, sizeof(c->near_nat_hop_kind));
    c->near_nat_rtt_count = 0;
    c->near_nat_rtt_pos = 0;
    c->near_nat_rtt_min_ms = 0;
    c->near_nat_probe_at = 0;
    near_nat_probe_close(c);
    udp_pool_probe_close(c);
    udp_stun_resolve_reset(c, 0);
    udp_stun_resolve_start(c);
    if (c->stun.fd >= 0) {
        /* The STUN probe may have borrowed the peer listener; a borrowed descriptor
         * is not ours to close. */
        if (!c->stun.shared)
            op_close(c->stun.fd);
        c->stun = (nat_stun){.fd = -1};
    }
    for (int family = 0; family < OP_FAM_COUNT; ++family) {
        if (!family_wanted(c, family) || !gateway_has(c, family)) {
            nat_discovery_close(&c->nat[family]);
            c->nat[family].shared = 0;
            c->nat[family].phase = 0;
            c->nat[family].type = NAT_UNKNOWN;
            continue;
        }
        nat_discovery_open(c, family);
    }
    return 0;
}

/* Watch the path this host is measured on. A Wi-Fi to mobile switch changes the source
 * address of the control connection at once and the address the gateway sees a moment
 * later; a carrier that re-NATs us behind the same interface changes only the latter.
 * Both are watched, and the ladder is re-run every NAT_PATH_RECHECK as well, so a change
 * that neither signal shows up in still gets measured. */
static void watch_network_path(fastp2p_client *c, uint64_t now) {
    char local[OP_ADDR_TEXT] = "";
    if (c->control_local.len)
        op_addr_text(&c->control_local, local, sizeof(local));
    int local_known = local[0] && strcmp(local, "0.0.0.0") && strcmp(local, "::");
    const char *observed = addr_text_set(c->ip[OP_FAM_V4]) ? c->ip[OP_FAM_V4] : "";
    /* Learn the first observation, so the next one has something to compare with. */
    if (!c->path_local[0] && local_known)
        snprintf(c->path_local, sizeof(c->path_local), "%s", local);
    if (!c->path_public[0] && *observed)
        snprintf(c->path_public, sizeof(c->path_public), "%s", observed);
    const char *why = NULL;
    if (c->restart_remeasure)
        why = "gateway requested restart";
    else if (local_known && c->path_local[0] && strcmp(local, c->path_local))
        why = "the local source address changed";
    else if (*observed && c->path_public[0] && strcmp(observed, c->path_public))
        why = "the address the gateway sees changed";
    int due = now >= c->path_recheck_at;
    if (!why && !due)
        return;
    /* Without a control connection there is nothing to measure against; the next step
     * after a reconnect retries. */
    if (!c->ws_connected)
        return;
    /* A carrier can flap: one ladder per ten seconds is enough. */
    if (!c->restart_remeasure && now < c->path_remeasure_at)
        return;
    if (why) {
        char note[192];
        snprintf(note, sizeof(note), "%s; measuring the NAT again", why);
        emit(c, FASTP2P_EVENT_TUNNEL, 0, 0, note);
    }
    /* A hop that is punching right now gets the measurement postponed: the two would
     * share the peer port and, on a symmetric NAT, corrupt the port sequence the
     * classification depends on. Retry shortly instead of skipping the cycle. */
    if (nat_remeasure(c)) {
        c->path_recheck_at = now + 2 * NS;
        c->path_remeasure_at = now + 2 * NS;
        return;
    }
    if (why) {
        for (int i = 0; i < NA; ++i) {
            if (!c->apps[i].used || !c->apps[i].local)
                continue;
            c->apps[i].udp_direct_tried = 0;
            c->apps[i].udp_reverse6_retry = 0;
            c->apps[i].ipv4_retry = 0;
            c->apps[i].lan_tried = 0;
            c->apps[i].peer_lookup_state = 0;
            c->apps[i].peer_lookup_deadline = 0;
        }
    }
    c->restart_remeasure = 0;
    c->path_remeasure_at = now + NAT_PATH_SETTLE;
    c->path_recheck_at = now + NAT_PATH_RECHECK;
    if (local_known)
        snprintf(c->path_local, sizeof(c->path_local), "%s", local);
    if (*observed)
        snprintf(c->path_public, sizeof(c->path_public), "%s", observed);
}
static void tick_nat(fastp2p_client *c, uint64_t now) {
    /* v4 is driven first so its socket work is identical to the old build; a
     * family that has not been started (fd < 0) is simply not counted. */
    for (int family = 0; family < OP_FAM_COUNT; ++family) {
        int was_running = c->nat[family].fd >= 0;
        if (was_running)
            tick_nat_family(c, family, now);
        /* An advisory family that finishes after the login went out publishes its
         * result over 6/9 rather than holding the connection back. Without this
         * the operator would wait for a full v6 probe timeout just to learn that
         * v4 was already ready. */
        if (was_running && c->nat[family].fd < 0 && c->ws && c->login_ok &&
            (family != primary_family(c) || c->nat_settled))
            report_nat(c);
    }
    if (c->nat_settled)
        return;
    /* Only the primary family's *first* probe window gates the login: a retry
     * runs afterwards and publishes its result over 6/9, so a blocked UDP probe
     * costs the historical two seconds and never six. */
    const nat_discovery *primary = &c->nat[primary_family(c)];
    /* A pending question about a second destination address is a refinement of a
     * verdict that is already usable, so it does not hold the login. */
    if (primary->fd >= 0 && !primary->retries && !primary->dep_phase)
        return;
    c->nat_settled = 1;
    connect_gateway(c);
}
uint32_t fastp2p_abi_version(void) {
    return FASTP2P_ABI_VERSION;
}
const char *fastp2p_version(void) {
    return FASTP2P_VERSION;
}
int fastp2p_client_create(const fastp2p_config *cfg, fastp2p_client **out) {
    if (!out)
        return FASTP2P_EINVAL;
    *out = NULL;
    if (op_platform_init())
        return FASTP2P_EIO;
    if (!cfg || cfg->struct_size < sizeof(*cfg) || cfg->abi_version != FASTP2P_ABI_VERSION ||
        (cfg->node && *cfg->node && !valid_node(cfg->node)) || !cfg->token || !cfg->gateway_host || !*cfg->gateway_host)
        return FASTP2P_EINVAL;
    fastp2p_client *c = calloc(1, sizeof(*c));
    if (!c)
        return FASTP2P_ENOMEM;
    if (copy_string(c->host, sizeof(c->host), cfg->gateway_host) ||
        (cfg->node && copy_string(c->node, sizeof(c->node), cfg->node)) ||
        (cfg->ca_file && copy_string(c->ca, sizeof(c->ca), cfg->ca_file))) {
        free(c);
        return FASTP2P_EINVAL;
    }
    /* SPEC: a gateway host may now be an IPv6 literal; every other character
     * still has to be a name character, so the old rejection of odd hosts is
     * unchanged. */
    if (!valid_gateway_host(c->host)) {
        free(c);
        return FASTP2P_EINVAL;
    }
    c->port = cfg->gateway_port ? cfg->gateway_port : 27183;
    c->public_port = c->requested_public_port = cfg->public_port;
    c->token = cfg->token;
    if (op_hostname(c->hostname, sizeof(c->hostname)))
        strcpy(c->hostname, "node");
    c->automatic_node = !cfg->node || !*cfg->node;
    if (c->automatic_node) {
        unsigned char bytes[16];
        if (RAND_bytes(bytes, sizeof(bytes)) != 1) {
            free(c);
            return FASTP2P_EIO;
        }
        for (unsigned i = 0; i < sizeof(bytes); ++i)
            snprintf(c->device_id + i * 2, 3, "%02x", bytes[i]);
        automatic_candidate(c);
    }
    c->node_id = op_node_id(c->node);
    c->callback = cfg->on_event;
    c->user = cfg->user;
    /* fds start closed: calloc leaves 0, which is a valid descriptor. */
    for (int family = 0; family < OP_FAM_COUNT; ++family) {
        c->listener[family] = c->udp_listener[family] = -1;
        c->nat[family].fd = c->nat[family].fd2 = -1;
        c->nat[family].phase = 0;
    }
    fp_tcp_nat_init(&c->tcp_nat);
    c->stun.fd = -1;
    c->near_nat_fd = -1;
    c->tcp_level.listener = c->tcp_level.dialer = -1;
    c->force_relay = getenv("FASTP2P_FORCE_RELAY") != NULL;
    /* Diagnostic only: pretend the probe classified us differently, so the punch
     * ladder and the port window can be exercised without a matching NAT. */
    c->nat_override = 0;
    const char *nat_override = getenv("FASTP2P_NAT_TYPE");
    if (nat_override && *nat_override) {
        long value = strtol(nat_override, NULL, 10);
        if (value == NAT_CONE || value == NAT_HARD_SYM || value == NAT_EASY_SYM_INC ||
            value == NAT_EASY_SYM_DEC)
            c->nat_override = (int)value;
    }
    /* Index 0 keeps the old default text; an unset v6 slot stays empty so a
     * later bind never trusts a bogus address. */
    snprintf(c->ip[OP_FAM_V4], OP_ADDR_TEXT, "%s", "0.0.0.0");
    snprintf(c->local_ip[OP_FAM_V4], OP_ADDR_TEXT, "%s", "0.0.0.0");
    for (int i = 0; i < NT; ++i) {
        c->tunnels[i].fd = c->tunnels[i].listen_fd = c->tunnels[i].alternate_fd =
            c->tunnels[i].cgn_sidecar_fd = c->tunnels[i].cgn_udp_sidecar_fd = -1;
        for (int p = 0; p < OP_FAM_COUNT; ++p)
            c->tunnels[i].probes[p].fd = -1;
    }
    for (int i = 0; i < NA; ++i) {
        c->apps[i].fd = -1;
        c->apps[i].tunnel_index = -1;
    }
    for (int i = 0; i < NP; ++i)
        c->pending[i].fd = -1;
    *out = c;
    return FASTP2P_OK;
}
void fp_client_validation_mode(fastp2p_client *c) { if(c)c->validate_only=1; }
void fp_client_set_ca_pem(fastp2p_client *c, const char *pem) { c->ca_pem = pem; }

void fp_client_set_auto_port_mapping(fastp2p_client *c, int enabled) { c->auto_port_mapping = enabled; }

void fp_client_set_tls_alias(fastp2p_client *c, const char *hostname, const char *pem) {
    c->tls_host = hostname;
    c->ca_pem = pem;
}
int fastp2p_client_set_config_handler(fastp2p_client *c,fastp2p_config_handler handler,void *user) {
    if(!c || c->running || c->in_callback)return FASTP2P_ESTATE;
    c->config_handler=handler;c->config_user=user;return FASTP2P_OK;
}
/* --- configuration push ---------------------------------------------------------------
 * The login frame advertises configPush from the presence of a handler, and the gateway only
 * pushes to clients that advertised it. An embedder that never registers one therefore never
 * receives anything - the console shows a witness list the node has never seen. So the client
 * binds itself: the built-in applier below adopts what it can without help (the witness lists,
 * the callback probe setting, the router-mapping switch), and an embedder that wants persistence
 * registers a binder instead. */
static fastp2p_config_binder config_binder;
static void *config_binder_user;
static int client_config_apply(const char *fields, uint64_t revision, void *user) {
    fastp2p_client *c = user;
    json_object *patch = json_tokener_parse(fields);
    char note[192];
    snprintf(note, sizeof(note), "config: push received revision=%llu bytes=%llu",
             (unsigned long long)revision, (unsigned long long)(fields ? strlen(fields) : 0));
    emit(c, FASTP2P_EVENT_TUNNEL, 0, 0, note);
    if (!patch || !json_object_is_type(patch, json_type_object)) {
        if (patch)
            json_object_put(patch);
        emit(c, FASTP2P_EVENT_ERROR, revision, FASTP2P_EINVAL,
             "config: push rejected (not a JSON document)");
        return FASTP2P_EINVAL;
    }
    int result = FASTP2P_OK;
    unsigned udp = 0, tcp = 0;
    fp_rule_update *rules = NULL;
    json_object *apps = NULL, *socks5 = NULL;
    int has_apps = json_object_object_get_ex(patch, "apps", &apps);
    int has_socks5 = json_object_object_get_ex(patch, "socks5", &socks5);
    if (has_apps || has_socks5) {
        if ((has_apps && (!apps || !json_object_is_type(apps, json_type_array))) ||
            (has_socks5 && (!socks5 || !json_object_is_type(socks5, json_type_array)))) {
            result = FASTP2P_EINVAL;
        } else {
            json_object *synth = json_object_new_object();
            json_object *net = json_object_new_object();
            if (!synth || !net) {
                if (synth)
                    json_object_put(synth);
                if (net)
                    json_object_put(net);
                result = FASTP2P_ENOMEM;
            } else {
                json_object_object_add(synth, "network", net);
                json_object_object_add(net, "ServerHost",
                                       json_object_new_string(c->host[0] ? c->host : "127.0.0.1"));
                json_object_object_add(net, "ServerPort",
                                       json_object_new_uint64(c->port ? c->port : 27183));
                if (c->automatic_node) {
                    json_object_object_add(net, "AutoNode", json_object_new_boolean(1));
                    const char *hint = c->node[0] ? c->node : c->node_hint;
                    if (*hint)
                        json_object_object_add(net, "NodeHint", json_object_new_string(hint));
                    if (c->device_id[0])
                        json_object_object_add(net, "DeviceID", json_object_new_string(c->device_id));
                } else if (c->node[0]) {
                    json_object_object_add(net, "Node", json_object_new_string(c->node));
                }
                json_object_object_add(net, "UDPSTUNServers", json_object_new_array());
                json_object_object_add(net, "TCPSTUNServers", json_object_new_array());
                if (has_apps)
                    json_object_object_add(synth, "apps", json_object_get(apps));
                if (has_socks5)
                    json_object_object_add(synth, "socks5", json_object_get(socks5));
                const char *synth_text =
                    json_object_to_json_string_ext(synth, JSON_C_TO_STRING_PLAIN);
                result = synth_text ? fp_client_rules_prepare(c, synth_text, &rules) : FASTP2P_ENOMEM;
                json_object_put(synth);
            }
        }
    }
    json_object *sdwan = NULL;
    if (!result && json_object_object_get_ex(patch, "sdwan", &sdwan) && sdwan) {
        if (!json_object_is_type(sdwan, json_type_object)) {
            result = FASTP2P_EINVAL;
        } else {
            char detail[96] = "";
            result = fp_client_sdwan_reconfigure(c, sdwan, detail, sizeof(detail));
        }
    }
    json_object *network = NULL;
    if (!result && json_object_object_get_ex(patch, "network", &network) && network) {
        if (!json_object_is_type(network, json_type_object)) {
            result = FASTP2P_EINVAL;
        } else {
            json_object *list = NULL;
            if (json_object_object_get_ex(network, "UDPSTUNServers", &list) && list) {
                udp = json_object_is_type(list, json_type_array)
                          ? (unsigned)json_object_array_length(list) : 0;
                if (fp_client_stun_config(c, list))
                    result = FASTP2P_EINVAL;
            }
            if (!result && json_object_object_get_ex(network, "TCPSTUNServers", &list) && list) {
                tcp = json_object_is_type(list, json_type_array)
                          ? (unsigned)json_object_array_length(list) : 0;
                if (fp_client_tcp_nat_reconfigure(c, list))
                    result = FASTP2P_EINVAL;
            }
            if (!result && json_object_object_get_ex(network, "TCPNatProbe", &list) && list &&
                fp_client_tcp_level_config(c, list))
                result = FASTP2P_EINVAL;
            if (!result && json_object_object_get_ex(network, "AutoPortMapping", &list) && list)
                fp_client_set_auto_port_mapping(c, json_object_get_boolean(list) ? 1 : 0);
        }
    }
    if (result) {
        if (rules)
            fp_client_rules_abort(rules);
        emit(c, FASTP2P_EVENT_ERROR, revision, result, "config: push rejected by the running client");
    } else {
        if (rules)
            fp_client_rules_commit(rules);
        snprintf(note, sizeof(note), "config: applied revision=%llu bytes=%llu hot=1 udp=%u tcp=%u",
                 (unsigned long long)revision,
                 (unsigned long long)(fields ? strlen(fields) : 0), udp, tcp);
        emit(c, FASTP2P_EVENT_TUNNEL, 0, 0, note);
    }
    json_object_put(patch);
    return result;
}
static int client_config_report(fastp2p_client *c, const char *path, int error) {
    const char *leaf = path && *path ? path : "builtin";
    const char *slash = strrchr(leaf, '/');
#ifdef _WIN32
    const char *backslash = strrchr(leaf, '\\');
    if (!slash || (backslash && backslash > slash))
        slash = backslash;
#endif
    char note[192];
    if (error)
        snprintf(note, sizeof(note), "config: sync bind failed path=%s errno=%d",
                 slash ? slash + 1 : leaf, error);
    else
        snprintf(note, sizeof(note), "config: sync bound path=%s", slash ? slash + 1 : leaf);
    emit(c, error ? FASTP2P_EVENT_ERROR : FASTP2P_EVENT_TUNNEL, 0, 0, note);
    return error ? -1 : 0;
}
/* Bind once per client: an embedder binder wins, otherwise the built-in applier is installed.
 * A handler that is already registered is left alone (the CLI registers its own before start),
 * and the call is idempotent so every path that knows the profile can call it. */
static int client_config_bind(fastp2p_client *c, const char *path) {
    if (!c)
        return -1;
    snprintf(c->config_path, sizeof(c->config_path), "%s", path ? path : "");
    if (config_binder) {
        int error = config_binder(c, path, config_binder_user);
        return client_config_report(c, path, error ? errno : 0);
    }
    if (!c->config_handler) {
        int error = fastp2p_client_set_config_handler(c, client_config_apply, c);
        if (error)
            return client_config_report(c, path, error);
    }
    return client_config_report(c, path, 0);
}
void fastp2p_client_set_config_binder(fastp2p_config_binder binder, void *user) {
    config_binder = binder;
    config_binder_user = user;
}
int fastp2p_client_set_config_path(fastp2p_client *c, const char *path) {
    return client_config_bind(c, path);
}
int fastp2p_client_config_push_supported(const fastp2p_client *c) {
    return c && c->config_handler != NULL;
}
int fp_client_config_push_supported(const fastp2p_client *c) {
    return fastp2p_client_config_push_supported(c);
}
int fastp2p_client_set_restart_handler(fastp2p_client *c, fastp2p_restart_handler handler, void *user) {
    if (!c || c->running || c->in_callback)
        return FASTP2P_ESTATE;
    c->restart_handler = handler;
    c->restart_user = user;
    return FASTP2P_OK;
}
int fastp2p_client_add_forward(fastp2p_client *c, const fastp2p_forward *f, uint64_t *id) {
    /* relay_node is appended to the struct, so callers built against the
     * earlier layout stay valid and simply have no opinion on the relay. */
    if (!c || !f || f->struct_size < offsetof(fastp2p_forward, relay_node) ||
        c->in_callback || !valid_node(f->peer_node) ||
        ((!c->automatic_node || c->login_ok) && !strcmp(f->peer_node, c->node)) || !f->local_port || !f->destination_port ||
        !f->destination_host || !*f->destination_host || !f->protocol ||
        (strcmp(f->protocol, "tcp") && strcmp(f->protocol, "udp")) ||
        (f->transport != FASTP2P_TRANSPORT_TCP && f->transport != FASTP2P_TRANSPORT_QUIC))
        return FASTP2P_EINVAL;
    for (int i = 0; i < NA; ++i)
        if (c->apps[i].used && c->apps[i].local && c->apps[i].port == f->local_port &&
            c->apps[i].udp == !strcmp(f->protocol, "udp"))
            return FASTP2P_ESTATE;
    for (int i = 0; i < NA; ++i)
        if (!c->apps[i].used) {
            app *a = &c->apps[i];
            memset(a, 0, sizeof(*a));
            a->fd = -1;
            a->tunnel_index = -1;
            if (copy_string(a->peer, sizeof(a->peer), f->peer_node) ||
                (f->struct_size >= sizeof(*f) && f->relay_node && *f->relay_node &&
                 (!valid_node(f->relay_node) ||
                  copy_string(a->relay_node, sizeof(a->relay_node), f->relay_node))) ||
                copy_string(a->destination, sizeof(a->destination), f->destination_host) ||
                copy_string(a->bind_ip, sizeof(a->bind_ip),
                            f->bind_ip ? f->bind_ip : "127.0.0.1") ||
                copy_string(a->name, sizeof(a->name), f->name ? f->name : "forward"))
                return FASTP2P_EINVAL;
            op_addr bind_address;
            if (op_addr_from_text(&bind_address, a->bind_ip, f->local_port))
                return FASTP2P_EINVAL;
            a->id = random_id();
            a->session = random_id();
            fp_random(a->secret, sizeof(a->secret));
            a->has_session = 1;
            a->port = f->local_port;
            a->dst_port = f->destination_port;
            a->udp = !strcmp(f->protocol, "udp");
            a->transport = f->transport;
            a->local = a->used = 1;
            a->fd = c->validate_only ? -1 : socket_bound_addr(a->udp, &bind_address, a->port, 0);
            if(c->validate_only) {if(id)*id=a->id;return FASTP2P_OK;}
            if (a->fd < 0 || (!a->udp && op_listen(a->fd, 64))) {
                if (a->fd >= 0)
                    op_close(a->fd);
                a->used = 0;
                return FASTP2P_EIO;
            }
            if (id)
                *id = a->id;
            return FASTP2P_OK;
        }
    return FASTP2P_ELIMIT;
}
int fastp2p_client_add_socks5(fastp2p_client *c, const fastp2p_socks5 *p, uint64_t *id) {
    if (!p || p->struct_size < offsetof(fastp2p_socks5,relay_node))
        return FASTP2P_EINVAL;
    const char *user = p->username ? p->username : "", *password = p->password ? p->password : "";
    if (strlen(user) > 255 || strlen(password) > 255 || (!*user != !*password))
        return FASTP2P_EINVAL;
    fastp2p_forward f = {.struct_size = sizeof(f),
                      .name = p->name ? p->name : "socks5",
                      .bind_ip = p->bind_ip,
                      .local_port = p->local_port,
                      .peer_node = p->peer_node,
                      .destination_host = "127.0.0.1",
                      .destination_port = 1,
                      .protocol = "tcp",
                      .transport = p->transport,
                      .relay_node = p->struct_size >= sizeof(*p) ? p->relay_node : NULL};
    uint64_t aid;
    int rv = fastp2p_client_add_forward(c, &f, &aid);
    if (rv)
        return rv;
    for (int i = 0; i < NA; ++i)
        if (c->apps[i].used && c->apps[i].id == aid) {
            app *a = &c->apps[i];
            a->socks = 1;
            a->no_relay = p->struct_size >= sizeof(*p) ? (p->no_relay != 0) : 0;
            a->destination[0] = 0;
            a->dst_port = 0;
            strcpy(a->socks_user, user);
            strcpy(a->socks_password, password);
            break;
        }
    if (id)
        *id = aid;
    return FASTP2P_OK;
}
void fp_client_mark_profile_rules(fastp2p_client *c) {
    for (int i = 0; i < NA; ++i) {
        app *a = &c->apps[i];
        if (!a->used || !a->local || a->sdwan || a->profile_rule)
            continue;
        a->profile_rule = 1;
        strcpy(a->configured_peer, a->peer);
        strcpy(a->configured_relay, a->relay_node);
    }
}

struct fp_rule_update {
    fastp2p_client *client, *candidate;
    /* Indexed by candidate rule: keep the owner of an existing slot when
     * replacing a rule with the same TCP/UDP protocol and source port. */
    int slot[NA];
    unsigned char reserved[NA], unchanged[NA], borrow[NA], deferred[NA];
    /* Listeners briefly closed so a new rule could take their exact port; the
     * slot itself is replaced at commit, so abort must bind them again. */
    int vacated[NA];
    int vacated_count;
};

static int stage_listener(app *next) {
    next->fd = socket_bound(next->udp, next->bind_ip, next->port, BIND_DEFAULT);
    if (next->fd < 0)
        return -1;
    if (!next->udp && op_listen(next->fd, 64)) {
        int error = errno;
        op_close(next->fd);
        next->fd = -1;
        errno = error;
        return -1;
    }
    return 0;
}

static void adopt_local_udp_overlays(fastp2p_client *c, int index) {
    /* A local UDP overlay sends through the rule's own listening socket. */
    for (int i = 0; i < NO; ++i)
        if (c->overlays[i].used && c->overlays[i].local_udp &&
            c->overlays[i].app_index == index)
            c->overlays[i].fd = c->apps[index].fd;
}

static void vacate_listener(fp_rule_update *update, int index) {
    app *a = &update->client->apps[index];
    if (a->fd < 0)
        return;
    op_close(a->fd);
    a->fd = -1;
    update->vacated[update->vacated_count++] = index;
}

static void release_update(fp_rule_update *update, int restore) {
    if (!update)
        return;
    fastp2p_client *c = update->client;
    /* Staged sockets belong to the candidate; free them before rebinding so the
     * old listener can take its port back. */
    fastp2p_client_destroy(update->candidate);
    update->candidate = NULL;
    if (restore)
        for (int k = 0; k < update->vacated_count; ++k) {
            int index = update->vacated[k];
            if (stage_listener(&c->apps[index])) {
                emit(c, FASTP2P_EVENT_ERROR, c->apps[index].id, FASTP2P_EIO,
                     "could not restore a listener after a rejected rule update");
                continue;
            }
            adopt_local_udp_overlays(c, index);
        }
    free(update);
}

static int same_rule_listener(const app *a, const app *b) {
    op_addr from, to;
    return a->port == b->port && a->udp == b->udp &&
           !op_addr_from_text(&from, a->bind_ip, a->port) &&
           !op_addr_from_text(&to, b->bind_ip, b->port) &&
           op_addr_family(&from) == op_addr_family(&to) && op_addr_equal(&from, &to);
}

static int same_profile_rule(const app *a, const app *b) {
    return same_rule_listener(a, b) && a->socks == b->socks &&
           a->transport == b->transport && a->no_relay == b->no_relay &&
           a->dst_port == b->dst_port && !strcmp(a->destination, b->destination) &&
           !strcmp(a->configured_peer, b->configured_peer) &&
           !strcmp(a->configured_relay, b->configured_relay) &&
           !strcmp(a->socks_user, b->socks_user) && !strcmp(a->socks_password, b->socks_password);
}

void fp_client_rules_abort(fp_rule_update *update) { release_update(update, 1); }

int fp_client_rules_prepare(fastp2p_client *c, const char *json, fp_rule_update **out) {
    if (!out)
        return FASTP2P_EINVAL;
    *out = NULL;
    if (!c || !json)
        return FASTP2P_EINVAL;
    if (!c->running || c->stopping || c->validate_only)
        return FASTP2P_ESTATE;
    fp_rule_update *update = calloc(1, sizeof(*update));
    if (!update)
        return FASTP2P_ENOMEM;
    update->client = c;
    char token[21];
    snprintf(token, sizeof(token), "%" PRIu64, c->token);
    int rv = fp_config_create_validation_client(json, token, &update->candidate);
    if (rv)
        goto fail;

    for (int i = 0; i < NA; ++i) {
        app *next = &update->candidate->apps[i];
        update->slot[i] = -1;
        if (c->apps[i].used && !c->apps[i].profile_rule)
            update->reserved[i] = 1;
        if (!next->profile_rule)
            continue;
        for (int j = 0; j < NA; ++j) {
            app *old = &c->apps[j];
            if (!old->used || !old->local || old->sdwan || old->udp != next->udp ||
                old->port != next->port)
                continue;
            if (!old->profile_rule) {
                rv = FASTP2P_ESTATE;
                goto fail;
            }
            update->slot[i] = j;
            update->reserved[j] = 1;
            update->unchanged[i] = same_profile_rule(old, next);
            update->borrow[i] = old->fd >= 0 && same_rule_listener(old, next);
            if (!strcmp(old->configured_peer, next->configured_peer))
                strcpy(next->peer, old->peer);
            if (!strcmp(old->configured_relay, next->configured_relay))
                strcpy(next->relay_node, old->relay_node);
            break;
        }
        /* Automatic profiles are parsed in a temporary instance that has not
         * received the running client's assigned node name. */
        if (!strcmp(next->peer, c->node)) {
            rv = FASTP2P_EINVAL;
            goto fail;
        }
    }
    int keep[NA] = {0};
    for (int i = 0; i < NA; ++i)
        if (update->slot[i] >= 0 && update->unchanged[i])
            keep[update->slot[i]] = 1;
    /* Bind every listener the new rule set needs. A port that only becomes free
     * after another rule moves is deferred: the rule that holds it is going away,
     * so its listener is closed here and rebound again if this update is aborted. */
    int deferred = 0;
    for (int i = 0; i < NA; ++i) {
        app *next = &update->candidate->apps[i];
        if (!next->profile_rule)
            continue;
        if (update->slot[i] < 0) {
            int j = 0;
            while (j < NA && update->reserved[j])
                ++j;
            if (j == NA) {
                rv = FASTP2P_ELIMIT;
                goto fail;
            }
            update->slot[i] = j;
            update->reserved[j] = 1;
        }
        if (update->borrow[i])
            continue;
        if (!stage_listener(next))
            continue;
        if (errno != EADDRINUSE) {
            rv = FASTP2P_EIO;
            goto fail;
        }
        update->deferred[i] = 1;
        ++deferred;
    }
    if (deferred) {
        int blocked = 0;
        for (int i = 0; i < NA; ++i) {
            if (!update->deferred[i])
                continue;
            const app *next = &update->candidate->apps[i];
            for (int j = 0; j < NA; ++j) {
                app *old = &c->apps[j];
                if (!old->used || !old->profile_rule || old->fd < 0 || keep[j] ||
                    old->udp != next->udp || old->port != next->port)
                    continue;
                /* This listener is about to be replaced: it is the one in the
                 * way, and closing it releases the port for the new rule. */
                int already = 0;
                for (int k = 0; k < update->vacated_count; ++k)
                    if (update->vacated[k] == j)
                        already = 1;
                if (!already)
                    vacate_listener(update, j);
                blocked = 1;
            }
        }
        if (!blocked) {
            /* Someone outside this client owns the port; nothing of ours can be
             * released to make room. */
            rv = FASTP2P_EIO;
            goto fail;
        }
        for (int i = 0; i < NA; ++i) {
            if (!update->deferred[i])
                continue;
            if (stage_listener(&update->candidate->apps[i])) {
                rv = FASTP2P_EIO;
                goto fail;
            }
        }
    }
    *out = update;
    return FASTP2P_OK;

fail:
    fp_client_rules_abort(update);
    return rv;
}

void fp_client_rules_commit(fp_rule_update *update) {
    if (!update)
        return;
    fastp2p_client *c = update->client;
    int keep[NA] = {0};
    for (int i = 0; i < NA; ++i)
        if (update->slot[i] >= 0 && update->unchanged[i])
            keep[update->slot[i]] = 1;
    uint64_t now = mono();
    for (int i = 0; i < NA; ++i) {
        app *old = &c->apps[i];
        if (old->used && old->profile_rule && !keep[i] && old->tunnel_index >= 0) {
            tunnel *t = &c->tunnels[old->tunnel_index];
            /* Start the release handshake from scratch for this detach. */
            t->detached_at = now;
            t->release_sent = 0;
            t->released = 0;
        }
    }
    for (int i = 0; i < NO; ++i) {
        overlay *o = &c->overlays[i];
        if (o->used && o->app_index >= 0 && c->apps[o->app_index].profile_rule &&
            !keep[o->app_index])
            /* Pending SOCKS handshakes cannot outlive their app slot here. */
            close_overlay_now(c, i, 1);
    }
    for (int i = 0; i < NA; ++i) {
        int slot = update->slot[i];
        if (slot < 0)
            continue;
        app *old = &c->apps[slot], *next = &update->candidate->apps[i];
        if (update->unchanged[i]) {
            /* A rename in the profile is metadata, not a new connection. */
            strcpy(old->name, next->name);
            if (!update->borrow[i]) {
                old->fd = next->fd;
                next->fd = -1;
            }
        } else {
            if (update->borrow[i])
                next->fd = old->fd;
            else if (old->used && old->fd >= 0)
                op_close(old->fd);
            OPENSSL_cleanse(old, sizeof(*old));
            *old = *next;
            next->fd = -1;
        }
    }
    for (int i = 0; i < NA; ++i) {
        app *old = &c->apps[i];
        if (!old->used || !old->profile_rule || update->reserved[i])
            continue;
        if (old->fd >= 0)
            op_close(old->fd);
        OPENSSL_cleanse(old, sizeof(*old));
        old->fd = -1;
        old->tunnel_index = -1;
    }
    /* An app is only a user of a tunnel. Other local rules or the remote
     * endpoint may still be carrying traffic through that same tunnel, so the
     * detached tunnel is only reclaimed after the peer confirms it is unused. */
    release_update(update, 0);
}

/* The configuration validator builds a throwaway client whose event callback is
 * empty, so a refusal reported only through emit() never reaches the log file. The
 * same text goes to stderr, which is where the background client keeps its log. */
static void sdwan_refusal(fastp2p_client *c, const char *note) {
    emit(c, FASTP2P_EVENT_ERROR, 0, FASTP2P_EINVAL, note);
    fprintf(stderr, "sdwan configuration rejected: %s\n", note);
}

/* The SD-WAN section is parsed before login, when this host is still known by its
 * hostname - xrwgx035 for a node the gateway calls xrwgxserver. A central section
 * whose Center is this very node then resolves to "not one of the peers", and every
 * packet is dropped later because sdwan_send cannot find an owner for the center.
 * Re-derive the index once the real node name is known. */
static void sdwan_reconcile(fastp2p_client *c) {
    fp_sdwan *state = c->sdwan;
    if (!state || !state->central || !state->center[0] || !c->node[0])
        return;
    int index = FP_SDWAN_NO_ROUTE;
    if (!strcmp(state->center, c->node))
        index = FP_SDWAN_LOCAL;
    else
        for (unsigned i = 0; i < state->peer_count; ++i)
            if (!strcmp(state->center, state->peers[i].node))
                index = (int)i;
    if (index == state->center_index)
        return;
    state->center_index = index;
    {
        char note[160];
        snprintf(note, sizeof(note), "sdwan center %s resolved to %s as node %s",
                 state->center, index == FP_SDWAN_LOCAL ? "this host" : "a peer", c->node);
        emit(c, FASTP2P_EVENT_TUNNEL, 0, 0, note);
    }
}

/* Apply a pushed SD-WAN section without restarting the client. Everything outside the
 * overlay is unchanged, so the tunnels that are not part of it must keep running: the
 * reload path tears the whole instance down, which on Windows blinks every forward rule
 * and every tunnel just because a branch moved. */
#if defined(__linux__) || defined(_WIN32) || defined(__APPLE__)
static const char *(*sdwan_start_hook)(fp_sdwan *) = NULL;
static const char *sdwan_start_call(fp_sdwan *state) {
    return sdwan_start_hook ? sdwan_start_hook(state) : fp_sdwan_start(state);
}

static void sdwan_clear_apps(fastp2p_client *c) {
    for (int i = 0; i < NA; ++i) {
        if (!c->apps[i].used || !c->apps[i].sdwan)
            continue;
        if (c->apps[i].fd >= 0)
            op_close(c->apps[i].fd);
        memset(&c->apps[i], 0, sizeof(c->apps[i]));
        c->apps[i].fd = -1;
        c->apps[i].tunnel_index = -1;
    }
}

static void sdwan_install_apps(fastp2p_client *c, fp_sdwan *state) {
    if (!state)
        return;
    for (unsigned i = 0; i < state->peer_count; ++i)
        state->peers[i].app_index = -1;
    int slot = 0;
    for (unsigned i = 0; i < state->peer_count; ++i) {
        if (state->central && state->center_index != FP_SDWAN_LOCAL && state->center_index != (int)i)
            continue;
        while (slot < NA && c->apps[slot].used)
            ++slot;
        if (slot >= NA)
            break;
        fp_sdwan_peer *peer = &state->peers[i];
        peer->app_index = slot;
        app *a = &c->apps[slot++];
        *a = (app){.used = 1, .local = 1, .sdwan = 1, .fd = -1, .tunnel_index = -1,
                   .transport = state->transport, .no_relay = state->no_relay, .id = random_id()};
        strcpy(a->peer, peer->node);
    }
}

static int sdwan_prepare_state(fastp2p_client *c, json_object *config, int replacing,
                               fp_sdwan **out) {
    fp_sdwan *state = malloc(sizeof(*state));
    if (!state)
        return FASTP2P_EIO;
    char why[192] = "";
    if (fp_sdwan_parse(state, config, why, sizeof(why))) {
        sdwan_refusal(c, why[0] ? why : "sdwan configuration rejected");
        free(state);
        return FASTP2P_EINVAL;
    }
    if (state->central && !strcmp(state->center, c->node))
        state->center_index = FP_SDWAN_LOCAL;
    for (unsigned i = 0; i < state->peer_count; ++i) {
        const char *peer = state->peers[i].node;
        if (!valid_node(peer) || !strcmp(c->node, peer)) {
            char note[128];
            snprintf(note, sizeof(note), "sdwan peer name %s is not a valid remote node", peer);
            sdwan_refusal(c, note);
            free(state);
            return FASTP2P_EINVAL;
        }
        if (state->central && !strcmp(state->center, peer))
            state->center_index = (int)i;
    }
    unsigned needed = !state->central || state->center_index == FP_SDWAN_LOCAL ? state->peer_count :
                      state->center_index >= 0 ? 1 : 0;
    unsigned available = 0;
    for (int i = 0; i < NA; ++i)
        available += !c->apps[i].used || (replacing && c->apps[i].sdwan);
    if (needed > available) {
        char note[160];
        snprintf(note, sizeof(note), "sdwan needs %u rule slots, only %u are free", needed, available);
        sdwan_refusal(c, note);
        free(state);
        return FASTP2P_EINVAL;
    }
    if (state->central && state->center[0] && state->center_index == FP_SDWAN_NO_ROUTE) {
        char note[192];
        snprintf(note, sizeof(note),
                 "sdwan center %s is not this node (%s) and not among the peers; peers still connect",
                 state->center, c->node[0] ? c->node : "?");
        emit(c, FASTP2P_EVENT_ERROR, 0, 0, note);
        fprintf(stderr, "sdwan configuration warning: %s\n", note);
    }
    *out = state;
    return FASTP2P_OK;
}
#endif

int fp_client_sdwan_reconfigure(fastp2p_client *c, json_object *config, char *detail,
                                size_t detail_length) {
#if defined(__linux__) || defined(_WIN32) || defined(__APPLE__)
    if (!c || !config)
        return FASTP2P_EINVAL;
    if (!c->running)
        return fp_client_sdwan_config(c, config);
    fp_sdwan *state = NULL;
    int rv = sdwan_prepare_state(c, config, 1, &state);
    if (rv)
        return rv;
    /* Keep the previous state alive across fp_sdwan_start(new) so a route conflict
     * or TUN failure rolls back cleanly instead of leaving SD-WAN dead until restart. */
    fp_sdwan *old = c->sdwan;
    int old_active = fp_sdwan_active(old);
    if (old)
        fp_sdwan_stop(old);
    sdwan_clear_apps(c);
    sdwan_install_apps(c, state);
    c->sdwan = state;
    c->sdwan->wakeup = client_sdwan_wakeup;
    c->sdwan->wakeup_user = c;
    sdwan_reconcile(c);
    const char *error = sdwan_start_call(c->sdwan);
    if (error) {
        emit(c, FASTP2P_EVENT_ERROR, 0, FASTP2P_EIO, error);
        fp_sdwan_stop(state);
        free(state);
        sdwan_clear_apps(c);
        c->sdwan = old;
        if (old) {
            old->wakeup = client_sdwan_wakeup;
            old->wakeup_user = c;
            sdwan_install_apps(c, old);
            sdwan_reconcile(c);
            if (old_active) {
                const char *restore_err = sdwan_start_call(old);
                if (restore_err) {
                    emit(c, FASTP2P_EVENT_ERROR, 0, FASTP2P_EIO, restore_err);
                    c->sdwan_retry_delay = 30 * NS;
                    c->sdwan_retry_at = mono() + c->sdwan_retry_delay;
                } else {
                    emit(c, FASTP2P_EVENT_TUNNEL, 0, 0,
                         "SD-WAN update failed; restored previous SD-WAN configuration");
                }
            }
        }
        return FASTP2P_EIO;
    }
    free(old);
    c->sdwan_retry_at = 0;
    c->sdwan_retry_delay = 0;
    if (detail && detail_length)
        snprintf(detail, detail_length, "%s transport, %u peers, %s",
                 state->transport == FASTP2P_TRANSPORT_TCP ? "tcp" : "quic", state->peer_count,
                 state->central ? "central" : "mesh");
    emit(c, FASTP2P_EVENT_TUNNEL, 0, 0, "SD-WAN section applied without restarting the client");
    if (state->nat_warning[0])
        emit(c, FASTP2P_EVENT_TUNNEL, 0, 0, state->nat_warning);
    return FASTP2P_OK;
#else
    (void)c;
    (void)config;
    (void)detail;
    (void)detail_length;
    return FASTP2P_EINVAL;
#endif
}

int fp_client_sdwan_config(fastp2p_client *c, json_object *config) {
#if defined(__linux__) || defined(_WIN32) || defined(__APPLE__)
    fp_sdwan *state = NULL;
    int rv = sdwan_prepare_state(c, config, 0, &state);
    if (rv)
        return rv;
    sdwan_install_apps(c, state);
    c->sdwan = state;
    sdwan_reconcile(c);
    return FASTP2P_OK;
#else
    (void)c;
    (void)config;
    return FASTP2P_EINVAL;
#endif
}

int fastp2p_client_attach_sdwan_tun(fastp2p_client *c, int fd) {
    if (!c || c->in_callback || c->running)
        return FASTP2P_ESTATE;
    return fp_sdwan_attach(c->sdwan, fd) ? FASTP2P_EINVAL : FASTP2P_OK;
}

int fastp2p_client_replace_sdwan_tun(fastp2p_client *c, int fd) {
    if (!c || c->in_callback)
        return FASTP2P_ESTATE;
    return fp_sdwan_replace(c->sdwan, fd) ? FASTP2P_EINVAL : FASTP2P_OK;
}

static int sdwan_dns_reachable(const fastp2p_client *c) {
    if (!c || !c->running || c->stopping)
        return 0;
    const fp_sdwan *state = c->sdwan;
    if (!state || !fp_sdwan_active(state) || !state->dns ||
        state->ignore_dns || state->dns_skipped_local)
        return 0;
    int owner = fp_sdwan_owner((fp_sdwan *)state, state->dns);
    if (owner == FP_SDWAN_LOCAL)
        return 0;
    if (owner >= 0) {
        int hop = (state->central && state->center_index != FP_SDWAN_LOCAL)
                      ? state->center_index : owner;
        if (hop < 0 || (unsigned)hop >= state->peer_count)
            return 0;
        int ai = state->peers[hop].app_index;
        if (ai < 0 || ai >= NA)
            return 0;
        const app *a = &c->apps[ai];
        return a->used && a->synced && a->tunnel_index >= 0 &&
               tunnel_ready(&c->tunnels[a->tunnel_index]);
    }
    if (fp_sdwan_private_or_overlay_ipv4(state->dns))
        return 0;
    for (unsigned i = 0; i < state->peer_count; ++i) {
        int ai = state->peers[i].app_index;
        if (ai >= 0 && ai < NA && c->apps[ai].used && c->apps[ai].synced &&
            c->apps[ai].tunnel_index >= 0 && tunnel_ready(&c->tunnels[c->apps[ai].tunnel_index]))
            return 1;
    }
    return 0;
}

int fastp2p_client_sdwan_dns_ready(const fastp2p_client *c) {
    return sdwan_dns_reachable(c) ? 1 : 0;
}

static void sync_sdwan_dns(fastp2p_client *c, uint64_t now) {
#if !defined(__ANDROID__)
    fp_sdwan *state = c->sdwan;
    if (!state || !state->dns || state->ignore_dns)
        return;
    if (sdwan_dns_reachable(c)) {
        state->dns_down_at = 0;
        if (!state->dns_applied && !state->dns_skipped_local && now >= state->dns_retry_at) {
            int rc = fp_sdwan_set_dns(state, 1);
            if (rc == 1) {
                state->dns_retry_at = 0;
                char note[128];
#if defined(__linux__)
                const char *mode = state->dns_backend == 2 ? ", backup resolv.conf" : ", secondary resolvectl";
#else
                const char *mode = "";
#endif
                snprintf(note, sizeof(note), "SD-WAN DNS enabled (%u.%u.%u.%u%s)",
                         (unsigned)(state->dns >> 24), (unsigned)((state->dns >> 16) & 255),
                         (unsigned)((state->dns >> 8) & 255), (unsigned)(state->dns & 255), mode);
                emit(c, FASTP2P_EVENT_TUNNEL, 0, 0, note);
            } else if (state->dns_skipped_local) {
                emit(c, FASTP2P_EVENT_TUNNEL, 0, 0,
                     "SD-WAN DNS skipped (DNS address belongs to local interface/LAN)");
            } else if (rc < 0) {
                state->dns_retry_at = now + 30 * NS;
                emit(c, FASTP2P_EVENT_ERROR, 0, FASTP2P_EIO,
                     "SD-WAN DNS could not be applied on this host; retrying later");
            }
        }
    } else if (state->dns_applied) {
        if (!state->dns_down_at) {
            state->dns_down_at = now ? now : 1;
        } else if (now >= state->dns_down_at + 3 * NS) {
            state->dns_down_at = 0;
            (void)fp_sdwan_set_dns(state, 0);
            emit(c, FASTP2P_EVENT_TUNNEL, 0, 0,
                 "SD-WAN DNS withdrawn (peer tunnel disconnected)");
        }
    } else {
        state->dns_down_at = 0;
    }
#else
    (void)c;
    (void)now;
#endif
}

static void tick_sdwan(fastp2p_client *c) {
    fp_sdwan *state = c->sdwan;
    if (!state)
        return;
    uint64_t now = mono();
    if (!fp_sdwan_active(state)) {
        if (c->sdwan_retry_at && now >= c->sdwan_retry_at) {
            state->wakeup = client_sdwan_wakeup;
            state->wakeup_user = c;
            const char *error = sdwan_start_call(state);
            if (!error) {
                c->sdwan_retry_at = 0;
                c->sdwan_retry_delay = 0;
                emit(c, FASTP2P_EVENT_TUNNEL, 0, 0, "SD-WAN TUN interface recovered");
                if (state->nat_warning[0])
                    emit(c, FASTP2P_EVENT_TUNNEL, 0, 0, state->nat_warning);
                char detail[64];
                const char *ifname = state->ifname[0] ? state->ifname : "fastp2p0";
                if (fp_firewall_open(c->public_port, has_udp_listener(c), ifname, detail,
                                     sizeof(detail)) == FP_FIREWALL_OK) {
                    char note[128];
                    snprintf(note, sizeof(note), "firewall: overlay interface open %s", detail);
                    emit(c, FASTP2P_EVENT_TUNNEL, 0, 0, note);
                }
            } else {
                int permanent = state->permanent_error;
                fp_sdwan_stop(state);
                if (permanent) {
                    c->sdwan_retry_delay = 1800 * NS;
                    c->sdwan_retry_at = now + c->sdwan_retry_delay;
                } else {
                    uint64_t next = c->sdwan_retry_delay ? c->sdwan_retry_delay * 2 : 30 * NS;
                    if (next > 600 * NS)
                        next = 600 * NS;
                    c->sdwan_retry_delay = next;
                    c->sdwan_retry_at = now + next;
                }
                emit(c, FASTP2P_EVENT_ERROR, 0, FASTP2P_EIO, error);
            }
        }
        return;
    }
    if (!state->route_heal_at) {
        state->route_heal_at = now + 2 * NS;
    } else if (now >= state->route_heal_at) {
        state->route_heal_at = now + 5 * NS;
        if (fp_sdwan_heal(state) > 0)
            emit(c, FASTP2P_EVENT_TUNNEL, 0, 0,
                 "SD-WAN restored missing Linux interface address or routes");
    }
    sync_sdwan_dns(c, now);
    int drained = 0;
    for (int i = 0; i < 128; ++i) {
        uint8_t frame[4 + FP_SDWAN_MTU];
        uint8_t *packet = frame + 4;
        errno = 0;
        int length = fp_sdwan_read(state, packet);
        if (length <= 0) {
            if (length < 0 && errno && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
                if (++state->read_errors >= 3) {
                    char note[128];
                    snprintf(note, sizeof(note),
                             "SD-WAN TUN read failed (%s); scheduling interface rebuild",
                             strerror(errno));
                    emit(c, FASTP2P_EVENT_ERROR, 0, FASTP2P_EIO, note);
                    state->read_errors = 0;
                    fp_sdwan_stop(state);
                    c->sdwan_retry_delay = 30 * NS;
                    c->sdwan_retry_at = mono() + c->sdwan_retry_delay;
                }
            }
            drained = 1;
            break;
        }
        state->read_errors = 0;
        uint32_t source, destination;
        if (fp_sdwan_ipv4(packet, (size_t)length, &source, &destination)) {
            ++state->drop_parse;
            continue;
        }
        if (fp_sdwan_owner(state, source) != FP_SDWAN_LOCAL) {
            ++state->drop_route;
            continue;
        }
        int owner = fp_sdwan_owner(state, destination);
        if (owner < 0) {
            ++state->drop_route;
            sdwan_note_drop(c, "no peer owns the destination");
            continue;
        }
        sdwan_send(c, owner, frame, packet, (size_t)length);
    }
    if (!drained)
        c->sdwan_more = 1;
}

int fastp2p_client_start(fastp2p_client *c) {
    if (!c || c->in_callback || c->running || c->multi)
        return FASTP2P_ESTATE;
    /* Before the session exists: a client that advertises no configuration support is never sent
     * a configuration, so this is what turns the console's witness list into something the node
     * can actually receive. Binding here means an embedder cannot forget it. */
    if (!c->config_handler)
        client_config_bind(c, c->config_path[0] ? c->config_path : NULL);
    op_once_run(&curl_once, initialize_curl);
    if (curl_initialization != CURLE_OK)
        return FASTP2P_EIO;
    /* SPEC: resolve both families. Probe every family this host can actually
     * reach the gateway on, so a dual-stack pair can negotiate v6, but keep the
     * historical v4 preference for the login and the reply address. */
    int found = resolve_any_families(c->host, c->port, FAM_BOTH, &c->gateway, c->gateway_addr);
    if (!found) {
        emit(c, FASTP2P_EVENT_ERROR, 0, FASTP2P_EIO, "gateway DNS resolution failed");
        return FASTP2P_EIO;
    }
    c->gateway_families = found;
    refresh_families(c);
    {
        /* One line that says why the client speaks the families it does. Without
         * it a v4-only decision (no AAAA, no v6 route, a blocked probe) is
         * indistinguishable in the log from a build that never had IPv6. */
        char message[128];
        snprintf(message, sizeof(message), "address families: resolved=%s%s wanted=%s%s",
                 (found & FAM_V4) ? "IPv4" : "", (found & FAM_V6) ? "+IPv6" : "",
                 (c->families_wanted & FAM_V4) ? "IPv4" : "",
                 (c->families_wanted & FAM_V6) ? "+IPv6" : "");
        emit(c, FASTP2P_EVENT_TUNNEL, 0, 0, message);
    }
    for (int i = 0; i < NA; ++i)
        if (c->apps[i].used && c->apps[i].local && !c->apps[i].sdwan && c->apps[i].fd < 0) {
            app *a = &c->apps[i];
            a->fd = socket_bound(a->udp, a->bind_ip, a->port, 0);
            if (a->fd < 0 || (!a->udp && op_listen(a->fd, 64))) {
                fastp2p_client_stop(c);
                return FASTP2P_EIO;
            }
        }
    int listener_error = start_peer_listeners(c);
    if (listener_error) {
        char message[160];
        if (c->public_port)
            snprintf(message, sizeof(message), "Cannot listen on configured TCP peer port %u: %s",
                     (unsigned)c->public_port, strerror(listener_error));
        else
            snprintf(message, sizeof(message), "Cannot listen on a TCP peer port in %u-%u: %s",
                     PEER_PORT_MIN, PEER_PORT_MIN + PEER_PORT_COUNT - 1,
                     strerror(listener_error));
        emit(c, FASTP2P_EVENT_ERROR, 0, FASTP2P_EIO, message);
        fastp2p_client_stop(c);
        return FASTP2P_EIO;
    }
    char peer_port_message[64];
    snprintf(peer_port_message, sizeof(peer_port_message), "%s peer listener port: %u",
             has_udp_listener(c) ? "TCP/UDP" : "TCP", (unsigned)c->public_port);
    emit(c, FASTP2P_EVENT_TUNNEL, 0, 0, peer_port_message);
    /* A hole-punch probe arrives on a port this side never dialled, and a packet written
     * into the overlay is inbound on its interface: every host firewall drops both until
     * something allows them, and each platform needs a different command. Best effort -
     * the client reports once and keeps running either way. */
    {
        char detail[64];
        int opened = fp_firewall_open(c->public_port, has_udp_listener(c), NULL, detail,
                                      sizeof(detail));
        if (opened == FP_FIREWALL_OK) {
            char note[128];
            snprintf(note, sizeof(note), "firewall: peer port %u open %s",
                     (unsigned)c->public_port, detail);
            emit(c, FASTP2P_EVENT_TUNNEL, 0, 0, note);
        } else if (opened == FP_FIREWALL_ABSENT) {
            /* Say so instead of staying silent: "did the port get opened?" cannot be
             * answered from the outside, and on Android it is the usual outcome - the
             * client runs inside a VpnService and only a rooted device owns netfilter. */
            char note[160];
            snprintf(note, sizeof(note),
                     "firewall: no rule tool on this host; peer port %u left as the system allows",
                     (unsigned)c->public_port);
            emit(c, FASTP2P_EVENT_TUNNEL, 0, 0, note);
        } else if (opened == FP_FIREWALL_DENIED) {
            char note[160];
            snprintf(note, sizeof(note),
                     "firewall: peer port %u stays closed %s; peers may fall back to relay",
                     (unsigned)c->public_port, detail);
            emit(c, FASTP2P_EVENT_TUNNEL, 0, 0, note);
        }
    }
    c->multi = curl_multi_init();
    if (!c->multi) {
        fastp2p_client_stop(c);
        return FASTP2P_EIO;
    }
    if (c->sdwan) {
        c->sdwan->wakeup = client_sdwan_wakeup;
        c->sdwan->wakeup_user = c;
        const char *error = fp_sdwan_start(c->sdwan);
        if (error) {
            /* Degrade gracefully: keep port forwards and SOCKS5 online; retry transient
             * errors with exponential backoff, but stop retrying permanent permission/tool errors. */
            int permanent = c->sdwan->permanent_error;
            emit(c, FASTP2P_EVENT_ERROR, 0, FASTP2P_EIO, error);
            fp_sdwan_stop(c->sdwan);
            c->sdwan_retry_delay = (permanent ? 1800 : 30) * NS;
            c->sdwan_retry_at = mono() + c->sdwan_retry_delay;
        } else {
            c->sdwan_retry_at = 0;
            c->sdwan_retry_delay = 0;
            char ready[160];
            const char *nat = c->sdwan->nat_backend == 3 ? ", nat=pf"
                            : c->sdwan->nat_backend == 2 ? ", nat=iptables"
                            : c->sdwan->nat_backend == 1 ? ", nat=nft" : "";
            snprintf(ready, sizeof(ready), "SD-WAN TUN interface ready (%s transport, %u peers, %s%s)",
                     c->sdwan->transport == FASTP2P_TRANSPORT_TCP ? "tcp" : "quic",
                     c->sdwan->peer_count, c->sdwan->central ? "central" : "mesh", nat);
            emit(c, FASTP2P_EVENT_TUNNEL, 0, 0, ready);
            if (c->sdwan->nat_warning[0])
                emit(c, FASTP2P_EVENT_TUNNEL, 0, 0, c->sdwan->nat_warning);
            {
                char detail[64];
                const char *ifname = c->sdwan->ifname[0] ? c->sdwan->ifname : "fastp2p0";
                if (fp_firewall_open(c->public_port, has_udp_listener(c), ifname, detail,
                                     sizeof(detail)) == FP_FIREWALL_OK) {
                    char note[128];
                    snprintf(note, sizeof(note), "firewall: overlay interface open %s", detail);
                    emit(c, FASTP2P_EVENT_TUNNEL, 0, 0, note);
                }
            }
        }
    }
    c->running = 1;
    c->started_mono = mono();
    if (c->auto_port_mapping && !c->validate_only)
        c->port_mapping = fp_port_mapping_start(c->listener[OP_FAM_V4] >= 0 ? c->public_port : 0,
                                                c->udp_listener[OP_FAM_V4] >= 0 ? c->public_port : 0);
    if (c->port_mapping && c->udp_listener[OP_FAM_V4] >= 0)
        c->port_mapping_wait_until = mono() + 4 * NS;
    /* Sampling waits for the login: resolving and probing the witnesses blocks this
     * single-threaded loop, and doing it while the control channel is still handshaking
     * starves the heartbeat the gateway expects. The step loop starts the probe once the
     * session is authenticated. */
    c->tcp_nat_reprepare = 3;
    c->tcp_nat_reprepare_at = 0;
    c->tcp_blade_count = 0;
    c->udp_blade_count = 0;
    c->tcp_cached_step = 0;
    c->tcp_cached_step_at = 0;
    c->tcp_preserve_seen = 0;
    c->tcp_preserve_hits = 0;
    c->udp_prev_port = 0;
    c->udp_prev_at = 0;
    c->udp_prev_server_ms = 0;
    c->udp_prev_self_pkts = 0;
    c->tcp_prev_self_syns = 0;
    c->udp_bg_rate = 0;
    c->udp_easy_escalated = 0;
    c->udp_dest_hashed = 0;
    c->udp_split_eim = 0;
    c->udp_split_eim_pools = 0;
    c->udp_multi_pool_half_seq = 0;
    c->udp_multi_pool_seq = 0;
    c->udp_easy_fail_streak = 0;
    memset(c->udp_dq_port, 0, sizeof(c->udp_dq_port));
    memset(c->udp_dq_at, 0, sizeof(c->udp_dq_at));
    c->udp_dq_rate = 0;
    c->udp_dq_ip[0] = 0;
    memset(c->tcp_dq_port, 0, sizeof(c->tcp_dq_port));
    memset(c->tcp_dq_at, 0, sizeof(c->tcp_dq_at));
    c->tcp_dq_rate = 0;
    c->tcp_dq_ip[0] = 0;
    c->gw_v6_probe_dead_until = 0;
    c->gateway_family_mode = 0;
    c->gateway_fast_fallback = 0;
    c->udp_pool_witness_count = 0;
    c->cgn_hop_calibrated = 0;
    c->cgn_hop_dist = 0;
    c->cgn_pub_transition_hop = 0;
    memset(c->near_nat_hop_kind, 0, sizeof(c->near_nat_hop_kind));
    c->near_nat_rtt_count = 0;
    c->near_nat_rtt_pos = 0;
    c->near_nat_rtt_min_ms = 0;
    c->near_nat_probe_at = 0;
    near_nat_probe_close(c);
    udp_pool_probe_close(c);
    udp_stun_resolve_reset(c, 0);
    udp_stun_resolve_start(c);
    c->udp_filter = c->tcp_filter = (nat_filter){0};
    c->tcp_level.phase = 0;
    c->tcp_handoff_at = 0;
    c->restart_remeasure = 0;
    c->stopping = 0;
    c->reconnect_at = 0;
    c->nat_settled = 0;
    c->path_local[0] = c->path_public[0] = 0;
    c->path_recheck_at = mono() + NAT_PATH_RECHECK;
    c->path_remeasure_at = 0;
    snprintf(c->ip[OP_FAM_V4], OP_ADDR_TEXT, "%s", "0.0.0.0");
    for (int family = 0; family < OP_FAM_COUNT; ++family) {
        c->nat[family].type = NAT_UNKNOWN;
        c->nat[family].phase = 0;
        c->nat[family].retries = 0;
        /* The diagnostic override is a forced value, so it must be visible from
         * the first login rather than only after a probe (which now retries). */
        if (family == OP_FAM_V4 && c->nat_override)
            c->nat[family].type = c->nat_override;
        nat_discovery_close(&c->nat[family]);
    }
    set_state(c, FASTP2P_CONNECTING, "discovering NAT and connecting to gateway");
    /* One discovery per family we mean to publish, each the old sequence. A
     * v4-only run opens exactly one v4 socket, as before. */
    int probing = 0;
    for (int family = 0; family < OP_FAM_COUNT; ++family) {
        if (!family_wanted(c, family) || !gateway_has(c, family))
            continue;
        probing += nat_discovery_open(c, family);
    }
    c->nat_settled = probing ? 0 : 1;
    if (!probing)
        connect_gateway(c);
    return FASTP2P_OK;
}
int fastp2p_client_step(fastp2p_client *c, unsigned wait_ms) {
    if (!c || !c->running || c->in_callback || c->stepping)
        return FASTP2P_ESTATE;
    c->stepping = 1;
    if (c->upgrade_stop_at &&
        (!op_buffer_size(&c->ws_tx) || mono() >= c->upgrade_stop_at)) {
        c->upgrade_stop_at = 0;
        c->stopping = 1;
    }
    if (c->stopping) {
        c->stepping = 0;
        return fastp2p_client_stop(c);
    }
    uint64_t now = mono();
    tick_nat(c, now);
    /* The path can change at any time (Wi-Fi to mobile is the common case), and every
     * measurement below describes the path it was taken on. */
    watch_network_path(c, now);
    if (c->tcp_nat_reprepare && c->ws && c->login_ok && now >= c->tcp_nat_reprepare_at) {
        /* 1 = a pushed configuration replaced the servers, 2 = the path changed and every
         * measurement has to be retaken, 3 = initial/restarted session start. Resolving
         * destinations belongs here rather than in the configuration callback, which runs
         * inside this loop and must not block. */
        int reason = c->tcp_nat_reprepare;
        c->tcp_nat_reprepare = 0;
        c->tcp_blade_count = 0;
        c->udp_blade_count = 0;
        c->tcp_cached_step = 0;
        c->tcp_cached_step_at = 0;
        c->tcp_preserve_seen = 0;
        c->tcp_preserve_hits = 0;
        fp_tcp_nat_close(&c->tcp_nat);
        c->tcp_nat.gateway_probe_v4 = c->gateway_tcp_probe_v4;
        fp_tcp_nat_prepare(&c->tcp_nat, c->gateway_addr, c->families_wanted);
        emit(c, FASTP2P_EVENT_TUNNEL, 0, 0,
             reason == 3 ? "measuring the TCP mapping"
                         : reason == 2 ? "path changed; re-measuring the TCP mapping"
                                       : "TCP probe servers changed; re-measuring the TCP mapping");
        {
            /* Which way the names are resolved matters when reading a disconnect: with the
             * worker a slow lookup costs the loop nothing, without it the walk blocks it. */
            char note[176];
            snprintf(note, sizeof(note), "TCP mapping probe: resolving %u witnesses (resolver=%s)",
                     c->tcp_nat.server_count,
                     fp_tcp_nat_resolver_running(&c->tcp_nat) ? "worker" : "inline fallback");
            emit(c, FASTP2P_EVENT_TUNNEL, 0, 0, note);
        }
    }
    int tcp_done = fp_tcp_nat_step(&c->tcp_nat, now);
    {
        /* One line per stall, not per tick: the peak is read and cleared here. */
        uint64_t step_last = 0, step_max = 0;
        unsigned step_slow = 0;
        fp_tcp_nat_step_stats(&c->tcp_nat, &step_last, &step_max, &step_slow);
        if (step_max > FP_TCP_STEP_SLOW_NS) {
            char note[192];
            snprintf(note, sizeof(note), "TCP mapping probe: step %llu ms (targets=%u, resolver=%s)",
                     (unsigned long long)(step_max / (NS / 1000)),
                     c->tcp_nat.family[OP_FAM_V4].target_count,
                     fp_tcp_nat_resolver_running(&c->tcp_nat) ? "worker" : "inline");
            emit(c, FASTP2P_EVENT_TUNNEL, 0, 0, note);
            fp_tcp_nat_step_stats_reset(&c->tcp_nat);
        }
    }
    if (tcp_done) {
        /* One line per family that finished a fresh observation, so the log
         * reads the same as before for a v4-only client and gains a v6 line
         * only when v6 was actually probed. */
        for (int family = 0; family < OP_FAM_COUNT; ++family) {
            const fp_tcp_family *f = &c->tcp_nat.family[family];
            if (!(tcp_done & family_bit(family)) || !f->collected)
                continue;
            char message[160];
            snprintf(message, sizeof(message),
                     "TCP NAT mapping (%s): %s; samples=%u destinationIPs=%u; filtering untested",
                     family == OP_FAM_V4 ? "IPv4" : "IPv6",
                     f->type == FP_NAT_STABLE ? "stable" :
                     f->type == FP_NAT_DEPENDENT ? "destination-dependent" : "unknown",
                     f->samples, f->destinations);
            emit(c, FASTP2P_EVENT_TUNNEL, 0, 0, message);
            /* One line per destination. A long witness list is how the address axis gets
             * measured across providers: a mapping that keeps its address is a
             * one-dimensional search for a peer, a mapping whose address follows the
             * destination leaves it nothing to aim at, and the verdict above cannot say
             * which of the two a NAT is. */
            for (unsigned i = 0; i < f->samples && i < FP_TCP_PROBE_MAX; ++i) {
                char via[OP_ADDR_TEXT], seen[OP_ADDR_TEXT], note[256];
                op_addr_text(&f->target_used[i], via, sizeof(via));
                op_addr_text(&f->mapped[i], seen, sizeof(seen));
                /* Address *and* port on both sides: the port a witness sees is what a peer
                 * has to aim at, and it is allocated per destination, so a line without it
                 * says nothing about the axis that matters. */
                snprintf(note, sizeof(note), "TCP mapping via %s:%u -> %s:%u", via,
                         (unsigned)op_addr_port(&f->target_used[i]), seen,
                         (unsigned)op_addr_port(&f->mapped[i]));
                emit(c, FASTP2P_EVENT_TUNNEL, 0, 0, note);
            }
            if (family == OP_FAM_V4) {
                if (f->obs_ttl > 0)
                    record_observed_ttl_with_init(c, f->init_ttl, -1, f->obs_ttl);
                tcp_blades_update_ex(c->tcp_blades, &c->tcp_blade_count, f->mapped, f->samples,
                                     f->source_port, f->measured_at ? f->measured_at : now);
                if (!c->tcp_blade_count && f->type == FP_NAT_DEPENDENT && f->samples >= 4u) {
                    op_addr f_ip = {0};
                    char ip_txt[OP_ADDR_TEXT] = "";
                    int one_ip = 1;
                    for (unsigned i = 0; i < f->samples && i < FP_TCP_PROBE_MAX; ++i) {
                        if (!f->mapped[i].len)
                            continue;
                        if (!f_ip.len) {
                            f_ip = f->mapped[i];
                            op_addr_text(&f_ip, ip_txt, sizeof(ip_txt));
                        } else if (!same_host(&f->mapped[i], &f_ip)) {
                            one_ip = 0;
                            break;
                        }
                    }
                    if (one_ip && ip_txt[0]) {
                        for (unsigned i = 0; i < f->samples && i < FP_TCP_PROBE_MAX; ++i)
                            if (f->mapped[i].len)
                                tcp_pba_env_note(c, ip_txt, op_addr_port(&f->mapped[i]));
                    }
                }
                if (!c->tcp_nat.inline_resolution)
                    udp_pool_probe_start(c, now);
                if (f->type == FP_NAT_DEPENDENT && f->source_port) {
                    for (unsigned i = 0; i < f->samples && i < FP_TCP_PROBE_MAX; ++i) {
                        uint16_t mport = op_addr_port(&f->mapped[i]);
                        if (!mport)
                            continue;
                        ++c->tcp_preserve_seen;
                        if (mport == f->source_port)
                            ++c->tcp_preserve_hits;
                    }
                }
            }
        }
        if (c->ws_connected)
            report_nat(c);
    }
    if (!c->ws && c->nat_settled && c->reconnect_at && now >= c->reconnect_at) {
        c->reconnect_at = 0;
        connect_gateway(c);
    }
    if (c->ws && c->login_ok && now - c->heartbeat_at >= 15 * NS)
        send_heartbeat(c);
    if (c->ws && c->login_ok && now - c->last_rx > 45 * NS)
        close_gateway(c);
    service_gateway(c);
    /* Start and refresh the filter measurements after login. */
    nat_stun_start(c, now);
    nat_stun_step(c, now);
    udp_pool_probe_tick(c, now);
    near_nat_probe_tick(c, now);
    /* TCP filtering probe: same window, verdict arrives asynchronously. */
    /* server.len is only known after the probe resolves its server, so the ports
     * configured text is what says a probe is wanted. */
    if (!c->tcp_level.phase && c->tcp_level.server_port && c->ws && c->login_ok &&
        now >= c->tcp_filter.next_at) {
        c->tcp_level.attempt = 0;
        /* The probe has to originate from the business port: only that mapping is
         * named by an operator firewall rule, so a callback to any other port is
         * dropped and the verdict would describe a port nobody can open. Release
         * the TCP listener for the probe window and rebuild it below. */
        c->tcp_relisten = 0;
        if (c->public_port && c->listener[OP_FAM_V4] >= 0 &&
            (!c->tcp_handoff_at || now - c->tcp_handoff_at >= NAT_FILTER_REFRESH)) {
            close_peer_listeners(c->listener);
            c->tcp_relisten = 1;
            c->tcp_handoff_at = now;
        }
    c->tcp_level.fixed_port = (uint16_t)c->public_port;
        fp_tcp_level_start(&c->tcp_level);
    }
    fp_tcp_level_step(&c->tcp_level, now);
    if (c->tcp_level.phase == 4) {
        char message[128];
        snprintf(message, sizeof(message),
                 "TCP NAT level: %d (callbacks accepted=%d same-port=%d other-ip=%d)",
                 c->tcp_level.level, c->tcp_level.accepted, c->tcp_level.same_port,
                 c->tcp_level.other_ip);
        emit(c, FASTP2P_EVENT_TUNNEL, 0, 0, message);
        nat_filter_record(&c->tcp_filter, c->tcp_level.level, mono());
        if (!c->tcp_level.level)
            c->tcp_handoff_at = 0;
        if (c->tcp_relisten) {
            c->tcp_relisten = 0;
            if (bind_peer_listeners(c, c->public_port, 0))
                emit(c, FASTP2P_EVENT_TUNNEL, 0, 0,
                     "TCP peer listener could not be restored after the probe");
        }
        c->tcp_level.phase = 0;
        if (c->ws && c->login_ok)
            report_nat(c);
    }
    c->sdwan_more = 0;
    c->tunnel_dirty_tx = 0;
    c->overlay_dirty_tx = 0;
    int low_lat = fastp2p_env_enabled("FASTP2P_LOW_LATENCY_POLL", 1);
    if (low_lat) {
        tick_accept(c, now);
        tick_port_mapping(c);
        tick_udp_listeners(c, now);
        tick_apps(c, now);
        tick_sdwan(c);
        report_sdwan(c, now);
        tick_socks(c, now);
        tick_overlays(c, now);
        c->tunnel_dirty_tx = 0;
        for (int i = 0; i < NT; ++i)
            tick_tunnel(c, i, now);
        if (c->tunnel_dirty_tx)
            flush_dirty_tunnels(c);
        if (c->overlay_dirty_tx) {
            c->overlay_dirty_tx = 0;
            for (int i = 0; i < NO; ++i) {
                overlay *o = &c->overlays[i];
                if (o->used && !o->local_udp && !o->udp && o->connected && o->fd >= 0 &&
                    op_buffer_size(&o->tx) && flush(o->fd, &o->tx))
                    close_overlay(c, i, 1);
            }
        }
        tick_relays(c, now);
    } else {
        tick_accept(c, now);
        tick_port_mapping(c);
        tick_udp_listeners(c, now);
        for (int i = 0; i < NT; ++i)
            tick_tunnel(c, i, now);
        tick_relays(c, now);
        tick_apps(c, now);
        tick_sdwan(c);
        report_sdwan(c, now);
        tick_socks(c, now);
        tick_overlays(c, now);
    }
    if (wait_ms > 10)
        wait_ms = 10;
    if (low_lat && c->sdwan_more)
        wait_ms = 0;
    uint64_t subburst_sleep_ns = 0;
    for (int i = 0; i < NT; ++i) {
        const tunnel *t = &c->tunnels[i];
        if (t->state == T_TCP_CONNECT && t->spray_plan_cursor < t->spray_plan_total &&
            (t->peer_blade_count > 0 || t->spray_plan_birthday)) {
            uint64_t cur = mono();
            wait_ms = 0;
            if (t->spray_next_subburst_ns > cur) {
                uint64_t rem = t->spray_next_subburst_ns - cur;
                if (!subburst_sleep_ns || rem < subburst_sleep_ns)
                    subburst_sleep_ns = rem > 200000ull ? 200000ull : rem;
            }
            break;
        }
    }
    if (wait_ms > 2) {
        for (int i = 0; i < NT; ++i) {
            const tunnel *t = &c->tunnels[i];
            if (t->state == T_PUNCH ||
                (t->state == T_TCP_CONNECT && (t->spray_until || t->spray_deferred || t->array_count)) ||
                t->cgn_sidecar_due_at || t->cgn_quic || t->cgn_udp_sidecar_fd >= 0 ||
                (t->cgn_sidecar_state && t->cgn_sidecar_fd >= 0)) {
                wait_ms = 2;
                break;
            }
        }
    }
    if (wait_ms && low_lat) {
        uint64_t cur = mono();
        for (int i = 0; i < NT; ++i) {
            const tunnel *t = &c->tunnels[i];
            if (!t->state)
                continue;
            const opq *qs[2] = {t->quic, t->cgn_quic};
            for (int qi = 0; qi < 2; ++qi) {
                const opq *q = qs[qi];
                if (!q)
                    continue;
                if (opq_has_more_tx(q)) {
                    wait_ms = 0;
                    break;
                }
                if (!opq_write_blocked(q)) {
                    uint64_t exp = opq_expiry(q);
                    if (exp != UINT64_MAX) {
                        if (exp <= cur) {
                            wait_ms = 0;
                            break;
                        }
                        uint64_t diff_ms = (exp - cur + MS - 1ull) / MS;
                        if (diff_ms < wait_ms)
                            wait_ms = (unsigned)diff_ms;
                    }
                }
            }
            if (!wait_ms)
                break;
        }
    }
    if (wait_ms || subburst_sleep_ns) {
        enum { POLL_EXTRA_CAP = 8 + NP + 3 * NT + NA + NO };
        struct curl_waitfd extra[POLL_EXTRA_CAP];
        unsigned count = 0;
        if (c->ws_connected && count < POLL_EXTRA_CAP) {
            extra[count] = (struct curl_waitfd){
                .fd = c->ws_socket,
                .events = (short)(CURL_WAIT_POLLIN |
                                  (op_buffer_size(&c->ws_tx) ? CURL_WAIT_POLLOUT : 0)),
            };
            ++count;
        }
        if (c->sdwan && c->sdwan->fd >= 0 && count < POLL_EXTRA_CAP)
            extra[count++] = (struct curl_waitfd){.fd = (curl_socket_t)c->sdwan->fd, .events = CURL_WAIT_POLLIN};
        for (int i = 0; i < NT && count < POLL_EXTRA_CAP; ++i) {
            const tunnel *t = &c->tunnels[i];
            if (!t->state || t->state == T_ACTIVE)
                continue;
            if (t->cgn_sidecar_state && t->cgn_sidecar_fd >= 0 && count < POLL_EXTRA_CAP) {
                short sev = t->cgn_sidecar_state == 1
                                ? CURL_WAIT_POLLOUT
                                : (short)(CURL_WAIT_POLLIN |
                                          (op_buffer_size(&t->cgn_sidecar_tx) ? CURL_WAIT_POLLOUT : 0));
                extra[count++] = (struct curl_waitfd){.fd = (curl_socket_t)t->cgn_sidecar_fd, .events = sev};
            }
            if (t->cgn_udp_sidecar_fd >= 0 && count < POLL_EXTRA_CAP) {
                short uev = CURL_WAIT_POLLIN;
                if (t->cgn_quic && opq_write_blocked(t->cgn_quic))
                    uev |= CURL_WAIT_POLLOUT;
                extra[count++] = (struct curl_waitfd){.fd = (curl_socket_t)t->cgn_udp_sidecar_fd, .events = uev};
            }
        }
        if (low_lat) {
            for (int f = 0; f < OP_FAM_COUNT; ++f) {
                if (c->udp_listener[f] >= 0 && count < POLL_EXTRA_CAP)
                    extra[count++] = (struct curl_waitfd){.fd = (curl_socket_t)c->udp_listener[f],
                                                          .events = CURL_WAIT_POLLIN};
                if (c->listener[f] >= 0 && count < POLL_EXTRA_CAP)
                    extra[count++] = (struct curl_waitfd){.fd = (curl_socket_t)c->listener[f],
                                                          .events = CURL_WAIT_POLLIN};
            }
            for (int i = 0; i < NP && count < POLL_EXTRA_CAP; ++i)
                if (c->pending[i].fd >= 0)
                    extra[count++] = (struct curl_waitfd){.fd = (curl_socket_t)c->pending[i].fd,
                                                          .events = CURL_WAIT_POLLIN};
            for (int i = 0; i < NT && count < POLL_EXTRA_CAP; ++i) {
                const tunnel *t = &c->tunnels[i];
                if (t->fd >= 0 &&
                    (t->state == T_ACTIVE || t->state == T_QUIC || t->state == T_HANDSHAKE)) {
                    short ev = CURL_WAIT_POLLIN;
                    if (t->quic ? opq_write_blocked(t->quic) : (op_buffer_size(&t->tx) > 0))
                        ev |= CURL_WAIT_POLLOUT;
                    extra[count++] = (struct curl_waitfd){.fd = (curl_socket_t)t->fd, .events = ev};
                }
            }
            for (int i = 0; i < NA && count < POLL_EXTRA_CAP; ++i) {
                const app *a = &c->apps[i];
                if (a->used && a->local && a->fd >= 0 && a->synced)
                    extra[count++] = (struct curl_waitfd){.fd = (curl_socket_t)a->fd,
                                                          .events = CURL_WAIT_POLLIN};
            }
            for (int i = 0; i < NO && count < POLL_EXTRA_CAP; ++i) {
                const overlay *o = &c->overlays[i];
                if (o->used && !o->local_udp && o->connected && o->fd >= 0) {
                    short ev = (short)(CURL_WAIT_POLLIN |
                                       ((!o->udp && op_buffer_size(&o->tx)) ? CURL_WAIT_POLLOUT : 0));
                    extra[count++] = (struct curl_waitfd){.fd = (curl_socket_t)o->fd, .events = ev};
                }
            }
        }
        int events;
        curl_multi_poll(c->multi, extra, count, (int)wait_ms, &events);
#if !defined(_WIN32)
        if (!wait_ms && subburst_sleep_ns) {
            struct timespec ts = {0, (long)subburst_sleep_ns};
            nanosleep(&ts, NULL);
        }
#endif
        service_gateway(c);
    }
    c->stepping = 0;
    if (c->stopping)
        return fastp2p_client_stop(c);
    return FASTP2P_OK;
}
int fastp2p_client_stop(fastp2p_client *c) {
    if (!c)
        return FASTP2P_EINVAL;
    if (c->in_callback || c->stepping) {
        c->stopping = 1;
        return FASTP2P_OK;
    }
    c->stopping = 1;
    c->running = 0;
    if (c->sdwan)
        fp_sdwan_stop(c->sdwan);
    c->sdwan_retry_at = 0;
    c->sdwan_retry_delay = 0;
    fp_port_mapping_stop(c->port_mapping);
    c->port_mapping = NULL;
    c->mapped_listener = (fp_mapped_ports){0};
    c->port_mapping_wait_until = 0;
    fp_tcp_nat_close(&c->tcp_nat);
    udp_stun_resolve_reset(c, 1);
    c->tcp_blade_count = 0;
    c->udp_blade_count = 0;
    c->tcp_cached_step = 0;
    c->tcp_cached_step_at = 0;
    c->tcp_preserve_seen = 0;
    c->tcp_preserve_hits = 0;
    c->udp_prev_port = 0;
    c->udp_prev_at = 0;
    c->udp_prev_server_ms = 0;
    c->udp_prev_self_pkts = 0;
    c->tcp_prev_self_syns = 0;
    c->udp_bg_rate = 0;
    c->udp_easy_escalated = 0;
    c->udp_dest_hashed = 0;
    c->udp_split_eim = 0;
    c->udp_split_eim_pools = 0;
    c->udp_multi_pool_half_seq = 0;
    c->udp_multi_pool_seq = 0;
    c->udp_easy_fail_streak = 0;
    memset(c->udp_dq_port, 0, sizeof(c->udp_dq_port));
    memset(c->udp_dq_at, 0, sizeof(c->udp_dq_at));
    c->udp_dq_rate = 0;
    c->udp_dq_ip[0] = 0;
    memset(c->tcp_dq_port, 0, sizeof(c->tcp_dq_port));
    memset(c->tcp_dq_at, 0, sizeof(c->tcp_dq_at));
    c->tcp_dq_rate = 0;
    c->tcp_dq_ip[0] = 0;
    c->gw_v6_probe_dead_until = 0;
    c->gateway_family_mode = 0;
    c->gateway_fast_fallback = 0;
    c->udp_pool_witness_count = 0;
    near_nat_probe_close(c);
    udp_pool_probe_close(c);
    if (c->stun.fd >= 0)
        op_close(c->stun.fd);
    c->stun = (nat_stun){.fd = -1};
    fp_tcp_level_close(&c->tcp_level);
    c->tcp_level.phase = 0;
    c->udp_filter = c->tcp_filter = (nat_filter){0};
    for (int i = 0; i < NT; ++i)
        close_tunnel(c, i, NULL);
    for (int i = 0; i < NO; ++i)
        if (c->overlays[i].used)
            close_overlay(c, i, 0);
    for (int i = 0; i < NP; ++i) {
        if (c->pending[i].fd >= 0)
            op_close(c->pending[i].fd);
        c->pending[i].fd = -1;
        op_buffer_clear(&c->pending[i].rx);
    }
    for (int i = 0; i < NA; ++i)
        if (c->apps[i].used && c->apps[i].local && c->apps[i].fd >= 0) {
            op_close(c->apps[i].fd);
            c->apps[i].fd = -1;
        }
    close_peer_listeners(c->listener);
    close_peer_listeners(c->udp_listener);
    for (int family = 0; family < OP_FAM_COUNT; ++family) {
        nat_discovery_close(&c->nat[family]);
        c->nat[family].phase = 0;
    }
    c->nat_settled = 0;
    close_gateway(c);
    if (c->multi) {
        curl_multi_cleanup(c->multi);
        c->multi = NULL;
    }
    c->ws = NULL;
    op_buffer_clear(&c->ws_rx);
    op_buffer_clear(&c->ws_tx);
    c->login_ok = c->report_ok = 0;
    set_state(c, FASTP2P_STOPPED, "client stopped");
    return FASTP2P_OK;
}
void fastp2p_client_destroy(fastp2p_client *c) {
    if (!c || c->in_callback || c->stepping)
        return;
    fastp2p_client_stop(c);
    for (int i = 0; i < NA; ++i)
        if (c->apps[i].used && c->apps[i].local && c->apps[i].fd >= 0)
            op_close(c->apps[i].fd);
    free(c->sdwan);
    OPENSSL_cleanse(c, sizeof(*c));
    free(c);
}
fastp2p_state fastp2p_client_state(const fastp2p_client *c) {
    return c ? c->state : FASTP2P_STOPPED;
}
uint16_t fastp2p_client_public_port(const fastp2p_client *c) {
    return c && c->running ? c->public_port : 0;
}
const char *fastp2p_client_last_error(const fastp2p_client *c) {
    return c ? c->error : "invalid client";
}
