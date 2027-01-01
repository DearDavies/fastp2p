package top.fastp2p.cclient;

final class NativeClient {
    static final int STEP_RESTART_REQUESTED = 1;
    static final int START_WAIT_NETWORK = 2;
    static { System.loadLibrary("fastp2p_jni"); }
    private NativeClient() {}
    static native long create(byte[] jsonUtf8, String decimalToken, String caPath, Object listener);
    static native int start(long handle);
    static native boolean connecting(long handle);
    static native int attachSdwanTun(long handle, int fd);
    static native int replaceSdwanTun(long handle, int fd);
    static native int sdwanDnsReady(long handle);
    static native int enableConfigPush(long handle);
    static native int updateLiveSdwan(long handle, byte[] jsonUtf8);
    static native int prepareGatewayRules(long handle, byte[] jsonUtf8);
    static native int publicPort(long handle);
    static native String nodeName(long handle);
    static native int step(long handle);
    static native void notifyNetworkChange(long handle);
    static native void destroy(long handle);
    static native String version();
    static native String bootstrap();
}
