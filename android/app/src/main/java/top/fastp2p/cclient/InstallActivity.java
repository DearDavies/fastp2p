package top.fastp2p.cclient;

import android.Manifest;
import android.app.Activity;
import android.app.AlertDialog;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.content.res.Configuration;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.net.Uri;
import android.net.VpnService;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.os.Process;
import android.os.SystemClock;
import android.provider.Settings;
import android.text.Editable;
import android.text.InputFilter;
import android.text.InputType;
import android.text.TextUtils;
import android.text.TextWatcher;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.view.WindowInsets;
import android.widget.Button;
import android.widget.EditText;
import android.widget.FrameLayout;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;
import java.io.IOException;
import java.util.List;
import java.util.Locale;

public final class InstallActivity extends Activity {
    private static final int REQUEST_NOTIFICATIONS = 1;
    private static final int REQUEST_UNKNOWN_SOURCES = 2;
    private static final int REQUEST_VPN_PERMISSION = 3;
    private static final int REQUEST_EXPORT_LOG_SAF = 4;

    private static String authorizedMigrateToken;

    private final Handler mainHandler = new Handler(Looper.getMainLooper());
    private final Runnable pollTask = new Runnable() {
        @Override public void run() {
            refreshUi(true);
            mainHandler.postDelayed(this, 1000L);
        }
    };
    private boolean renderedRunning, renderedVpnPending, renderedRootUpdate;
    private int renderedState;
    private String renderedMode, renderedError;
    private boolean readingLog;

    private boolean dark;
    private int cBg, cCard, cCard2, cField, cText, cSub, cBrand, cBrandSoft, cOrange, cOrangeSoft, cRed, cRedSoft;

    private String installPath;
    private String pendingConnectToken;
    private boolean updatingTokenText;
    private boolean vpnPromptIssuedForSession;
    private boolean autoHeadlessMode;
    private boolean autoHeadlessStarted;
    private String autoToken;
    private boolean autoMigrate;

    private TextView modeSubtitleView;
    private TextView rootUpdateBtn;
    private FrameLayout statusBadgeContainer;
    private TextView statusIconText;
    private ProgressBar statusSpinner;
    private TextView statusTitleView;
    private TextView statusSubtitleView;
    private TextView errorBannerView;
    private Button authorizeVpnBtn;
    private View metricsDivider;
    private LinearLayout metricsContainer;
    private TextView metricNodeVal;
    private TextView metricUptimeVal;
    private TextView metricSdwanVal;
    private TextView metricPortVal;

    private TextView tokenCountView;
    private EditText tokenEdit;
    private TextView tokenQuickBtn;
    private TextView tokenHintView;
    private Button connectBtn;

    private TextView logPreviewView;
    private TextView exportNoticeView;

    static synchronized void authorizeMigrate(String token) {
        authorizedMigrateToken = token;
    }

    private static synchronized boolean consumeAuthorizedMigrate(String token) {
        if (authorizedMigrateToken == null) return false;
        boolean match = token != null && authorizedMigrateToken.equals(token);
        authorizedMigrateToken = null;
        return match;
    }

    private static boolean isValidToken(String value) {
        return value != null && value.matches("[1-9][0-9]{15}");
    }

    @Override protected void onCreate(Bundle state) {
        super.onCreate(state);
        Intent launch = getIntent();
        installPath = launch == null ? null : launch.getStringExtra("install");
        if (state != null && installPath == null) installPath = state.getString("installPath");

        if (installPath != null && !installPath.isEmpty()) {
            handlePackageInstallRequest();
            return;
        }

        String extraToken = launch == null ? null : launch.getStringExtra("token");
        boolean fromNotification = launch != null && launch.getBooleanExtra("fromNotification", false);
        String action = launch == null ? null : launch.getAction();
        boolean isInstrumentationDirectReconnect = (action == null && !fromNotification && extraToken == null
                && SecretStore.enrolled(this));
        if (extraToken != null || isInstrumentationDirectReconnect) {
            autoHeadlessMode = true;
            autoToken = extraToken;
            autoMigrate = launch != null && launch.getBooleanExtra("migrate", false);
            if (autoToken != null && !isValidToken(autoToken)) {
                Toast.makeText(this, "安装 Token 无效", Toast.LENGTH_LONG).show();
                finish();
                return;
            }
            return;
        }

        initPalette();
        buildUi();
        loadSavedToken();
        refreshUi();
    }

    @Override protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        setIntent(intent);
        String nextInstall = intent == null ? null : intent.getStringExtra("install");
        if (nextInstall != null && !nextInstall.isEmpty()) {
            installPath = nextInstall;
            handlePackageInstallRequest();
            return;
        }
        if (!autoHeadlessMode && tokenEdit != null) {
            refreshUi();
        }
    }

    @Override protected void onSaveInstanceState(Bundle outState) {
        super.onSaveInstanceState(outState);
        if (installPath != null) outState.putString("installPath", installPath);
    }

    @Override protected void onResume() {
        super.onResume();
        if (isFinishing()) return;
        if (autoHeadlessMode) {
            if (!autoHeadlessStarted) {
                autoHeadlessStarted = true;
                startHeadlessAutomation();
            }
            return;
        }
        if (tokenEdit != null) {
            refreshUi();
            mainHandler.removeCallbacks(pollTask);
            mainHandler.postDelayed(pollTask, 1000L);
        }
    }

    @Override protected void onPause() {
        mainHandler.removeCallbacks(pollTask);
        super.onPause();
    }

    @Override protected void onDestroy() {
        mainHandler.removeCallbacks(pollTask);
        mainHandler.removeCallbacks(hideNoticeTask);
        super.onDestroy();
    }

    private void handlePackageInstallRequest() {
        if (!getPackageManager().canRequestPackageInstalls()) {
            startActivityForResult(new Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                    Uri.parse("package:" + getPackageName())), REQUEST_UNKNOWN_SOURCES);
            return;
        }
        prepareInstallation();
    }

    private void prepareInstallation() {
        if (tokenEdit == null) {
            TextView progress = new TextView(this);
            progress.setText("正在准备安装包…");
            progress.setGravity(Gravity.CENTER);
            setContentView(progress);
        }
        UpdateInstaller.install(this, installPath, () -> {
            if (!isDestroyed()) finish();
        });
    }

    private void startHeadlessAutomation() {
        boolean alreadyEnrolled = SecretStore.enrolled(this);
        String existingToken = "";
        if (alreadyEnrolled) {
            try { existingToken = SecretStore.token(this); } catch (Exception ignored) { }
        }
        String token = autoToken;
        if (alreadyEnrolled && token != null && token.equals(existingToken)) token = null;
        boolean trusted = false;
        if (autoMigrate) {
            if (consumeAuthorizedMigrate(token)) {
                trusted = true;
            } else if (Build.VERSION.SDK_INT >= 34) {
                int launcherUid = getLaunchedFromUid();
                trusted = launcherUid == Process.myUid() || launcherUid == 0 || launcherUid == 2000;
            } else {
                String caller = getCallingPackage();
                trusted = "com.android.shell".equals(caller) || getPackageName().equals(caller);
            }
        }
        Intent intent = new Intent(this, FastP2PService.class);
        if (token != null) intent.putExtra("token", token);
        intent.putExtra("migrate", autoMigrate && trusted);
        SecretStore.preferences(this).edit().putBoolean("enabled", true).apply();
        startForegroundService(intent);
        finish();
    }

    private void initPalette() {
        int nightFlags = getResources().getConfiguration().uiMode & Configuration.UI_MODE_NIGHT_MASK;
        dark = (nightFlags == Configuration.UI_MODE_NIGHT_YES);
        cBg = dark ? Color.parseColor("#000000") : Color.parseColor("#F2F2F7");
        cCard = dark ? Color.parseColor("#1C1C1E") : Color.parseColor("#FFFFFF");
        cCard2 = dark ? Color.parseColor("#262629") : Color.parseColor("#F5F6FA");
        cField = dark ? Color.parseColor("#2C2C2E") : Color.parseColor("#EFEFF4");
        cText = dark ? Color.parseColor("#F5F5F7") : Color.parseColor("#111113");
        cSub = dark ? Color.parseColor("#98989F") : Color.parseColor("#6E6E73");
        cBrand = dark ? Color.parseColor("#14C7B4") : Color.parseColor("#10B6A4");
        cBrandSoft = dark ? Color.argb(46, 20, 199, 180) : Color.argb(34, 16, 182, 164);
        cOrange = dark ? Color.parseColor("#FF9F0A") : Color.parseColor("#FF9500");
        cOrangeSoft = dark ? Color.argb(46, 255, 159, 10) : Color.argb(36, 255, 149, 0);
        cRed = dark ? Color.parseColor("#FF453A") : Color.parseColor("#FF3B30");
        cRedSoft = dark ? Color.argb(46, 255, 69, 58) : Color.argb(30, 255, 59, 48);
    }

    private int dp(int value) {
        return Math.round(TypedValue.applyDimension(
                TypedValue.COMPLEX_UNIT_DIP, value, getResources().getDisplayMetrics()));
    }

    private GradientDrawable rounded(int color, int radiusDp) {
        GradientDrawable d = new GradientDrawable();
        d.setColor(color);
        d.setCornerRadius(dp(radiusDp));
        return d;
    }

    private GradientDrawable circle(int color) {
        GradientDrawable d = new GradientDrawable();
        d.setShape(GradientDrawable.OVAL);
        d.setColor(color);
        return d;
    }

    private void buildUi() {
        ScrollView scroll = new ScrollView(this);
        scroll.setBackgroundColor(cBg);
        scroll.setFillViewport(true);

        final LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        final int padH = dp(20);
        final int padTop = dp(18);
        final int padBottom = dp(28);
        root.setPadding(padH, padTop, padH, padBottom);
        scroll.addView(root, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));

        scroll.setOnApplyWindowInsetsListener((view, insets) -> {
            int leftInset = 0;
            int topInset;
            int rightInset = 0;
            int bottomInset;
            if (Build.VERSION.SDK_INT >= 30) {
                android.graphics.Insets sys = insets.getInsets(WindowInsets.Type.systemBars());
                leftInset = sys.left;
                topInset = sys.top;
                rightInset = sys.right;
                bottomInset = sys.bottom;
            } else {
                topInset = legacyTopInset(insets);
                bottomInset = legacyBottomInset(insets);
            }
            root.setPadding(padH + leftInset, padTop + topInset, padH + rightInset, padBottom + bottomInset);
            return insets;
        });

        root.addView(buildHeader());
        root.addView(buildStatusCard(), verticalLp(14));
        root.addView(buildTokenCard(), verticalLp(14));
        root.addView(buildConnectButton(), verticalLp(16));
        root.addView(buildLogCard(), verticalLp(14));
        root.addView(buildExportNotice(), verticalLp(12));

        setContentView(scroll);
    }

    @SuppressWarnings("deprecation")
    private static int legacyTopInset(WindowInsets insets) {
        return insets.getSystemWindowInsetTop();
    }

    @SuppressWarnings("deprecation")
    private static int legacyBottomInset(WindowInsets insets) {
        return insets.getSystemWindowInsetBottom();
    }

    private LinearLayout.LayoutParams verticalLp(int topMarginDp) {
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lp.topMargin = dp(topMarginDp);
        return lp;
    }

    private View buildHeader() {
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER_VERTICAL);

        ImageView logo = new ImageView(this);
        logo.setImageResource(R.drawable.ic_fastp2p_logo);
        logo.setScaleType(ImageView.ScaleType.FIT_CENTER);
        LinearLayout.LayoutParams logoLp = new LinearLayout.LayoutParams(dp(42), dp(42));
        logoLp.rightMargin = dp(12);
        row.addView(logo, logoLp);

        LinearLayout titles = new LinearLayout(this);
        titles.setOrientation(LinearLayout.VERTICAL);
        TextView appTitle = new TextView(this);
        appTitle.setText("FastP2P");
        appTitle.setTextColor(cText);
        appTitle.setTextSize(TypedValue.COMPLEX_UNIT_SP, 21);
        appTitle.setTypeface(Typeface.DEFAULT_BOLD);
        titles.addView(appTitle);

        modeSubtitleView = new TextView(this);
        modeSubtitleView.setText("Root / 系统 VPN");
        modeSubtitleView.setTextColor(cSub);
        modeSubtitleView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        titles.addView(modeSubtitleView);

        LinearLayout.LayoutParams titlesLp = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        row.addView(titles, titlesLp);

        rootUpdateBtn = new TextView(this);
        rootUpdateBtn.setText("Root 更新");
        rootUpdateBtn.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        rootUpdateBtn.setTypeface(Typeface.DEFAULT_BOLD);
        rootUpdateBtn.setTextColor(cSub);
        rootUpdateBtn.setBackground(rounded(cCard, 12));
        rootUpdateBtn.setPadding(dp(11), dp(6), dp(11), dp(6));
        rootUpdateBtn.setOnClickListener(v -> startActivity(new Intent(this, RootUpdateActivity.class)));
        row.addView(rootUpdateBtn);

        return row;
    }

    private View buildStatusCard() {
        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setBackground(rounded(cCard, 18));
        card.setPadding(dp(18), dp(18), dp(18), dp(18));

        LinearLayout top = new LinearLayout(this);
        top.setOrientation(LinearLayout.HORIZONTAL);
        top.setGravity(Gravity.CENTER_VERTICAL);

        statusBadgeContainer = new FrameLayout(this);
        statusBadgeContainer.setBackground(circle(cField));
        LinearLayout.LayoutParams badgeLp = new LinearLayout.LayoutParams(dp(52), dp(52));
        badgeLp.rightMargin = dp(14);

        statusIconText = new TextView(this);
        statusIconText.setGravity(Gravity.CENTER);
        statusIconText.setTextSize(TypedValue.COMPLEX_UNIT_SP, 20);
        statusIconText.setTypeface(Typeface.DEFAULT_BOLD);
        statusBadgeContainer.addView(statusIconText, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));

        statusSpinner = new ProgressBar(this);
        statusSpinner.setIndeterminate(true);
        statusSpinner.setVisibility(View.GONE);
        FrameLayout.LayoutParams spinLp = new FrameLayout.LayoutParams(dp(24), dp(24), Gravity.CENTER);
        statusBadgeContainer.addView(statusSpinner, spinLp);

        top.addView(statusBadgeContainer, badgeLp);

        LinearLayout texts = new LinearLayout(this);
        texts.setOrientation(LinearLayout.VERTICAL);
        statusTitleView = new TextView(this);
        statusTitleView.setText("未连接");
        statusTitleView.setTextColor(cText);
        statusTitleView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 20);
        statusTitleView.setTypeface(Typeface.DEFAULT_BOLD);
        texts.addView(statusTitleView);

        statusSubtitleView = new TextView(this);
        statusSubtitleView.setText("输入 16 位 Token 后点击连接");
        statusSubtitleView.setTextColor(cSub);
        statusSubtitleView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        LinearLayout.LayoutParams subLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        subLp.topMargin = dp(3);
        texts.addView(statusSubtitleView, subLp);

        top.addView(texts, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        card.addView(top);

        errorBannerView = new TextView(this);
        errorBannerView.setTextColor(cRed);
        errorBannerView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        errorBannerView.setBackground(rounded(cRedSoft, 12));
        errorBannerView.setPadding(dp(12), dp(10), dp(12), dp(10));
        errorBannerView.setVisibility(View.GONE);
        card.addView(errorBannerView, verticalLp(12));

        authorizeVpnBtn = new Button(this);
        authorizeVpnBtn.setAllCaps(false);
        authorizeVpnBtn.setText("授权系统 VPN（启用异地组网）");
        authorizeVpnBtn.setTextColor(Color.WHITE);
        authorizeVpnBtn.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14);
        authorizeVpnBtn.setTypeface(Typeface.DEFAULT_BOLD);
        authorizeVpnBtn.setBackground(rounded(cOrange, 12));
        authorizeVpnBtn.setVisibility(View.GONE);
        authorizeVpnBtn.setOnClickListener(v -> requestVpnAuthorization());
        card.addView(authorizeVpnBtn, verticalLp(12));

        metricsDivider = new View(this);
        metricsDivider.setBackgroundColor(dark ? Color.argb(30, 255, 255, 255) : Color.argb(26, 60, 60, 67));
        metricsDivider.setVisibility(View.GONE);
        LinearLayout.LayoutParams divLp = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 1);
        divLp.topMargin = dp(14);
        divLp.bottomMargin = dp(12);
        card.addView(metricsDivider, divLp);

        metricsContainer = new LinearLayout(this);
        metricsContainer.setOrientation(LinearLayout.VERTICAL);
        metricsContainer.setVisibility(View.GONE);

        LinearLayout row1 = new LinearLayout(this);
        row1.setOrientation(LinearLayout.HORIZONTAL);
        metricNodeVal = addMetricTile(row1, "节点名称", "-", false, true);
        metricUptimeVal = addMetricTile(row1, "在线时长", "00:00:00", true, false);
        metricsContainer.addView(row1);

        LinearLayout row2 = new LinearLayout(this);
        row2.setOrientation(LinearLayout.HORIZONTAL);
        metricSdwanVal = addMetricTile(row2, "SD-WAN 地址", "未下发", true, true);
        metricPortVal = addMetricTile(row2, "业务端口", "-", true, false);
        metricsContainer.addView(row2, verticalLp(10));

        card.addView(metricsContainer);
        return card;
    }

    private TextView addMetricTile(LinearLayout parent, String label, String initial, boolean mono, boolean rightGap) {
        LinearLayout tile = new LinearLayout(this);
        tile.setOrientation(LinearLayout.VERTICAL);
        tile.setBackground(rounded(cCard2, 12));
        tile.setPadding(dp(12), dp(10), dp(12), dp(10));

        TextView title = new TextView(this);
        title.setText(label);
        title.setTextColor(cSub);
        title.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        tile.addView(title);

        TextView val = new TextView(this);
        val.setText(initial);
        val.setTextColor(cText);
        val.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14);
        val.setTypeface(mono ? Typeface.MONOSPACE : Typeface.DEFAULT, Typeface.BOLD);
        val.setSingleLine(true);
        val.setEllipsize(TextUtils.TruncateAt.END);
        LinearLayout.LayoutParams valLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        valLp.topMargin = dp(3);
        tile.addView(val, valLp);

        LinearLayout.LayoutParams tileLp = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        if (rightGap) tileLp.rightMargin = dp(10);
        parent.addView(tile, tileLp);
        return val;
    }

    private View buildTokenCard() {
        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setBackground(rounded(cCard, 18));
        card.setPadding(dp(16), dp(16), dp(16), dp(16));

        LinearLayout head = new LinearLayout(this);
        head.setOrientation(LinearLayout.HORIZONTAL);
        head.setGravity(Gravity.CENTER_VERTICAL);

        TextView label = new TextView(this);
        label.setText("安装 Token");
        label.setTextColor(cSub);
        label.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        label.setTypeface(Typeface.DEFAULT_BOLD);
        head.addView(label, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        tokenCountView = new TextView(this);
        tokenCountView.setText("0 / 16");
        tokenCountView.setTextColor(cSub);
        tokenCountView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        tokenCountView.setTypeface(Typeface.MONOSPACE);
        head.addView(tokenCountView);
        card.addView(head);

        LinearLayout fieldBox = new LinearLayout(this);
        fieldBox.setOrientation(LinearLayout.HORIZONTAL);
        fieldBox.setGravity(Gravity.CENTER_VERTICAL);
        fieldBox.setBackground(rounded(cField, 12));
        fieldBox.setPadding(dp(14), dp(6), dp(8), dp(6));

        tokenEdit = new EditText(this);
        tokenEdit.setHint("请输入 16 位数字 Token");
        tokenEdit.setHintTextColor(cSub);
        tokenEdit.setTextColor(cText);
        tokenEdit.setTextSize(TypedValue.COMPLEX_UNIT_SP, 15);
        tokenEdit.setTypeface(Typeface.MONOSPACE);
        tokenEdit.setSingleLine(true);
        tokenEdit.setBackground(null);
        tokenEdit.setInputType(InputType.TYPE_CLASS_NUMBER);
        tokenEdit.setFilters(new InputFilter[]{new InputFilter.LengthFilter(16)});
        tokenEdit.addTextChangedListener(new TextWatcher() {
            @Override public void beforeTextChanged(CharSequence s, int start, int count, int after) {}
            @Override public void onTextChanged(CharSequence s, int start, int before, int count) {}
            @Override public void afterTextChanged(Editable s) {
                if (updatingTokenText) return;
                String raw = s.toString();
                String cleaned = digitsOnly(raw);
                if (!cleaned.equals(raw)) {
                    updatingTokenText = true;
                    s.replace(0, s.length(), cleaned);
                    updatingTokenText = false;
                }
                if (!FastP2PService.running && !FastP2PService.lastError.isEmpty()) {
                    FastP2PService.lastError = "";
                }
                refreshUi();
            }
        });
        fieldBox.addView(tokenEdit, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        tokenQuickBtn = new TextView(this);
        tokenQuickBtn.setText("粘贴");
        tokenQuickBtn.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        tokenQuickBtn.setTypeface(Typeface.DEFAULT_BOLD);
        tokenQuickBtn.setPadding(dp(10), dp(7), dp(10), dp(7));
        tokenQuickBtn.setOnClickListener(v -> handleTokenQuickAction());
        fieldBox.addView(tokenQuickBtn);

        card.addView(fieldBox, verticalLp(10));

        tokenHintView = new TextView(this);
        tokenHintView.setText("请输入网关控制台分配的 16 位数字 Token。");
        tokenHintView.setTextColor(cSub);
        tokenHintView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        card.addView(tokenHintView, verticalLp(8));

        return card;
    }

    private View buildConnectButton() {
        connectBtn = new Button(this);
        connectBtn.setAllCaps(false);
        connectBtn.setText("连接");
        connectBtn.setTextColor(Color.WHITE);
        connectBtn.setTextSize(TypedValue.COMPLEX_UNIT_SP, 16);
        connectBtn.setTypeface(Typeface.DEFAULT_BOLD);
        connectBtn.setMinHeight(dp(52));
        connectBtn.setBackground(rounded(cBrand, 16));
        connectBtn.setOnClickListener(v -> handleConnectToggle());
        return connectBtn;
    }

    private View buildLogCard() {
        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.HORIZONTAL);
        card.setGravity(Gravity.CENTER_VERTICAL);
        card.setBackground(rounded(cCard, 18));
        card.setPadding(dp(16), dp(14), dp(16), dp(14));

        LinearLayout left = new LinearLayout(this);
        left.setOrientation(LinearLayout.HORIZONTAL);
        left.setGravity(Gravity.CENTER_VERTICAL);
        left.setOnClickListener(v -> showLogDialog());

        TextView icon = new TextView(this);
        icon.setText(">_");
        icon.setTextColor(cSub);
        icon.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        icon.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        icon.setGravity(Gravity.CENTER);
        icon.setBackground(rounded(cField, 8));
        LinearLayout.LayoutParams iconLp = new LinearLayout.LayoutParams(dp(32), dp(32));
        iconLp.rightMargin = dp(10);
        left.addView(icon, iconLp);

        LinearLayout texts = new LinearLayout(this);
        texts.setOrientation(LinearLayout.VERTICAL);
        TextView title = new TextView(this);
        title.setText("运行日志");
        title.setTextColor(cText);
        title.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14);
        title.setTypeface(Typeface.DEFAULT_BOLD);
        texts.addView(title);

        logPreviewView = new TextView(this);
        logPreviewView.setText("暂无日志");
        logPreviewView.setTextColor(cSub);
        logPreviewView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        logPreviewView.setSingleLine(true);
        logPreviewView.setEllipsize(TextUtils.TruncateAt.END);
        texts.addView(logPreviewView);

        left.addView(texts, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        card.addView(left, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        TextView exportBtn = new TextView(this);
        exportBtn.setText("导出");
        exportBtn.setTextColor(cBrand);
        exportBtn.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        exportBtn.setTypeface(Typeface.DEFAULT_BOLD);
        exportBtn.setBackground(rounded(cBrandSoft, 8));
        exportBtn.setPadding(dp(12), dp(7), dp(12), dp(7));
        exportBtn.setOnClickListener(v -> triggerLogExport());
        LinearLayout.LayoutParams expLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        expLp.leftMargin = dp(10);
        card.addView(exportBtn, expLp);

        return card;
    }

    private View buildExportNotice() {
        exportNoticeView = new TextView(this);
        exportNoticeView.setTextColor(cBrand);
        exportNoticeView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        exportNoticeView.setTypeface(Typeface.DEFAULT_BOLD);
        exportNoticeView.setGravity(Gravity.CENTER);
        exportNoticeView.setBackground(rounded(cBrandSoft, 12));
        exportNoticeView.setPadding(dp(14), dp(10), dp(14), dp(10));
        exportNoticeView.setVisibility(View.GONE);
        return exportNoticeView;
    }

    private void loadSavedToken() {
        if (!SecretStore.enrolled(this)) return;
        try {
            String saved = SecretStore.token(this);
            if (isValidToken(saved)) {
                updatingTokenText = true;
                tokenEdit.setText(saved);
                tokenEdit.setSelection(saved.length());
                updatingTokenText = false;
            }
        } catch (Exception ignored) {
        }
    }

    private String currentToken() {
        return tokenEdit == null ? "" : tokenEdit.getText().toString().trim();
    }

    private static String digitsOnly(String raw) {
        if (raw == null) return "";
        StringBuilder out = new StringBuilder(16);
        for (int i = 0; i < raw.length() && out.length() < 16; ++i) {
            char ch = raw.charAt(i);
            if (ch >= '0' && ch <= '9') out.append(ch);
        }
        return out.toString();
    }

    private void handleTokenQuickAction() {
        if (FastP2PService.running) return;
        String current = currentToken();
        if (!current.isEmpty()) {
            tokenEdit.setText("");
            return;
        }
        ClipboardManager cm = getSystemService(ClipboardManager.class);
        if (cm == null) return;
        ClipData clip = cm.getPrimaryClip();
        if (clip == null || clip.getItemCount() == 0) return;
        CharSequence text = clip.getItemAt(0).coerceToText(this);
        if (text == null) return;
        String cleaned = digitsOnly(text.toString());
        if (cleaned.isEmpty()) {
            Toast.makeText(this, "剪贴板中没有有效数字", Toast.LENGTH_SHORT).show();
            return;
        }
        tokenEdit.setText(cleaned);
        tokenEdit.setSelection(cleaned.length());
    }

    private void handleConnectToggle() {
        if (FastP2PService.running) {
            vpnPromptIssuedForSession = false;
            Intent stop = new Intent(this, FastP2PService.class).setAction(FastP2PService.STOP);
            startService(stop);
            refreshUi();
            mainHandler.postDelayed(this::refreshUi, 200L);
            return;
        }
        String token = currentToken();
        if (!isValidToken(token)) {
            Toast.makeText(this, "请输入 16 位非零开头的数字 Token", Toast.LENGTH_SHORT).show();
            return;
        }
        pendingConnectToken = token;
        vpnPromptIssuedForSession = false;
        if (Build.VERSION.SDK_INT >= 33
                && checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
            requestPermissions(new String[]{Manifest.permission.POST_NOTIFICATIONS}, REQUEST_NOTIFICATIONS);
            return;
        }
        launchConnection(token);
    }

    private void launchConnection(String token) {
        pendingConnectToken = null;
        boolean enrolled = SecretStore.enrolled(this);
        String existing = "";
        if (enrolled) {
            try { existing = SecretStore.token(this); } catch (Exception ignored) { }
        }
        boolean changingToken = enrolled && !token.equals(existing);
        Intent intent = new Intent(this, FastP2PService.class);
        intent.putExtra("userInitiated", true);
        if (!enrolled || changingToken) {
            intent.putExtra("token", token);
        }
        if (changingToken) {
            intent.putExtra("migrate", true);
        }
        SecretStore.preferences(this).edit().putBoolean("enabled", true).apply();
        startForegroundService(intent);
        refreshUi();
        mainHandler.postDelayed(this::refreshUi, 200L);
    }

    private void requestVpnAuthorization() {
        Intent consent = VpnService.prepare(this);
        if (consent != null) {
            startActivityForResult(consent, REQUEST_VPN_PERMISSION);
        } else if (FastP2PService.running) {
            startForegroundService(new Intent(this, FastP2PService.class).setAction(FastP2PService.RECONFIGURE));
        }
    }

    private void triggerLogExport() {
        if (AppLog.canExportDirectlyToDownloads()) {
            new Thread(() -> {
                try {
                    String path = AppLog.exportToDownloads(getApplicationContext());
                    runOnUiThread(() -> showExportNotice("已导出到下载目录：" + path));
                } catch (IOException error) {
                    runOnUiThread(() -> showExportNotice("导出日志失败：" + error.getMessage()));
                }
            }, "fastp2p-export-log").start();
            return;
        }
        Intent create = new Intent(Intent.ACTION_CREATE_DOCUMENT);
        create.addCategory(Intent.CATEGORY_OPENABLE);
        create.setType("text/plain");
        create.putExtra(Intent.EXTRA_TITLE, AppLog.EXPORT_FILENAME);
        startActivityForResult(create, REQUEST_EXPORT_LOG_SAF);
    }

    private void showExportNotice(String message) {
        if (exportNoticeView == null) return;
        exportNoticeView.setText(message);
        exportNoticeView.setVisibility(View.VISIBLE);
        mainHandler.removeCallbacks(hideNoticeTask);
        mainHandler.postDelayed(hideNoticeTask, 3500L);
    }

    private final Runnable hideNoticeTask = new Runnable() {
        @Override public void run() {
            if (exportNoticeView != null) exportNoticeView.setVisibility(View.GONE);
        }
    };

    private void showLogDialog() {
        if (readingLog) return;
        readingLog = true;
        new Thread(() -> {
            List<String> lines = AppLog.readLines(getApplicationContext(), 200);
            String body = lines.isEmpty() ? "暂无运行日志" : String.join("\n", lines);
            runOnUiThread(() -> {
                readingLog = false;
                if (!isFinishing() && !isDestroyed()) displayLogDialog(body);
            });
        }, "fastp2p-read-log").start();
    }

    private void displayLogDialog(String body) {
        ScrollView sv = new ScrollView(this);
        TextView tv = new TextView(this);
        tv.setText(body);
        tv.setTextColor(cText);
        tv.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        tv.setTypeface(Typeface.MONOSPACE);
        tv.setTextIsSelectable(true);
        tv.setPadding(dp(18), dp(14), dp(18), dp(14));
        sv.addView(tv);

        new AlertDialog.Builder(this)
                .setTitle("运行日志")
                .setView(sv)
                .setPositiveButton("导出 fastp2p.log", (d, w) -> triggerLogExport())
                .setNeutralButton("清空", (d, w) -> {
                    AppLog.clear(this);
                    refreshUi();
                })
                .setNegativeButton("关闭", null)
                .show();
    }

    private void refreshUi() {
        refreshUi(false);
    }

    private static void updateText(TextView view, String text) {
        if (!TextUtils.equals(view.getText(), text)) view.setText(text);
    }

    private void refreshUi(boolean periodic) {
        if (tokenEdit == null) return;

        boolean running = FastP2PService.running;
        int gwState = FastP2PService.state;
        boolean gwOnline = running && gwState == 2;
        boolean gwReconnecting = running && gwState == 3;
        boolean gwConnecting = running && !gwOnline && !gwReconnecting;
        String err = FastP2PService.lastError == null ? "" : FastP2PService.lastError;
        String tunMode = FastP2PService.tunMode == null ? "" : FastP2PService.tunMode;
        boolean vpnPending = running && FastP2PService.vpnPermissionPending;

        if (vpnPending && !vpnPromptIssuedForSession) {
            vpnPromptIssuedForSession = true;
            requestVpnAuthorization();
        }

        String latest = AppLog.latestLine(this);
        updateText(logPreviewView, latest.isEmpty() ? "暂无日志" : latest);
        if (gwOnline) {
            String node = FastP2PService.nodeName;
            updateText(metricNodeVal, TextUtils.isEmpty(node) ? "-" : node);
            long since = FastP2PService.connectedAtMs;
            long sec = since > 0 ? Math.max(0L, (SystemClock.elapsedRealtime() - since) / 1000L) : 0L;
            updateText(metricUptimeVal, formatDuration(sec));
            String sdIp = FastP2PService.sdwanIp;
            updateText(metricSdwanVal, TextUtils.isEmpty(sdIp) ? "未下发"
                    : FastP2PService.dnsMountedLive ? sdIp + " · DNS" : sdIp);
            int port = FastP2PService.publicPort;
            updateText(metricPortVal, port > 0 ? String.valueOf(port) : "-");
            err = ""; // Tunnel failures do not change the gateway's online banner.
        }

        // Only live metrics and the log normally change on a timer tick. Token
        // edits, lifecycle and permission callbacks always request a full render.
        boolean rootUpdateOn = RootUpdateInstaller.enabled(this);
        if (periodic && running == renderedRunning && gwState == renderedState
                && vpnPending == renderedVpnPending && rootUpdateOn == renderedRootUpdate
                && tunMode.equals(renderedMode) && err.equals(renderedError)) return;
        renderedRunning = running;
        renderedState = gwState;
        renderedVpnPending = vpnPending;
        renderedRootUpdate = rootUpdateOn;
        renderedMode = tunMode;
        renderedError = err;

        String headerMode;
        if (!tunMode.isEmpty()) {
            headerMode = tunMode;
        } else if (gwOnline) {
            headerMode = "直连模式 · 端口转发 / SOCKS5";
        } else {
            headerMode = "端口转发 / SOCKS5 · 按需 Root / VPN";
        }
        modeSubtitleView.setText(headerMode);
        rootUpdateBtn.setText(rootUpdateOn ? "Root 更新 · 开" : "Root 更新");
        rootUpdateBtn.setTextColor(rootUpdateOn ? cBrand : cSub);
        rootUpdateBtn.setBackground(rounded(rootUpdateOn ? cBrandSoft : cCard, 12));

        String token = currentToken();
        boolean valid = isValidToken(token);
        tokenEdit.setEnabled(!running);
        tokenEdit.setAlpha(running ? 0.65f : 1.0f);
        String countText = token.length() + " / 16";
        tokenCountView.setText(countText);
        tokenCountView.setTextColor(valid ? cBrand : cSub);

        if (running) {
            tokenQuickBtn.setText("已锁定");
            tokenQuickBtn.setEnabled(false);
            tokenQuickBtn.setTextColor(cSub);
            tokenQuickBtn.setBackground(null);
            tokenHintView.setText("连接期间已锁定 Token，断开后可修改。");
            tokenHintView.setTextColor(cSub);
        } else if (!token.isEmpty()) {
            tokenQuickBtn.setText("清空");
            tokenQuickBtn.setEnabled(true);
            tokenQuickBtn.setTextColor(cRed);
            tokenQuickBtn.setBackground(rounded(cRedSoft, 8));
            tokenHintView.setText(valid ? "Token 格式有效，点击下方「连接」接入网关。" : "Token 必须为 16 位非零开头的数字。");
            tokenHintView.setTextColor(valid ? cBrand : cOrange);
        } else {
            tokenQuickBtn.setText("粘贴");
            tokenQuickBtn.setEnabled(true);
            tokenQuickBtn.setTextColor(cBrand);
            tokenQuickBtn.setBackground(rounded(cBrandSoft, 8));
            tokenHintView.setText("请输入网关控制台分配的 16 位数字 Token。");
            tokenHintView.setTextColor(cSub);
        }

        if (gwOnline) {
            statusTitleView.setText("已连接");
            String sub = tunMode.isEmpty()
                    ? "已连接网关 · 端口转发 / SOCKS5"
                    : "已连接网关 · " + tunMode;
            statusSubtitleView.setText(sub);
            statusBadgeContainer.setBackground(circle(cBrandSoft));
            statusSpinner.setVisibility(View.GONE);
            statusIconText.setVisibility(View.VISIBLE);
            statusIconText.setText("✓");
            statusIconText.setTextColor(cBrand);

            metricsDivider.setVisibility(View.VISIBLE);
            metricsContainer.setVisibility(View.VISIBLE);
        } else if (gwConnecting || gwReconnecting) {
            statusTitleView.setText(gwReconnecting ? "未连接（重连中）" : "正在连接…");
            statusSubtitleView.setText(gwReconnecting
                    ? "与网关连接中断，正在自动重连…"
                    : "正在拨号并等待网关鉴权上线…");
            statusBadgeContainer.setBackground(circle(cOrangeSoft));
            statusIconText.setVisibility(View.GONE);
            statusSpinner.setVisibility(View.VISIBLE);
            metricsDivider.setVisibility(View.GONE);
            metricsContainer.setVisibility(View.GONE);
        } else {
            statusTitleView.setText("未连接");
            if (!err.isEmpty()) {
                statusSubtitleView.setText("网关连接失败，请检查 Token 后重试");
                statusBadgeContainer.setBackground(circle(cRedSoft));
                statusIconText.setText("!");
                statusIconText.setTextColor(cRed);
            } else {
                statusSubtitleView.setText(valid ? "尚未连接网关，点击下方按钮开始连接" : "输入 16 位 Token 后点击连接");
                statusBadgeContainer.setBackground(circle(cField));
                statusIconText.setText("○");
                statusIconText.setTextColor(cSub);
            }
            statusSpinner.setVisibility(View.GONE);
            statusIconText.setVisibility(View.VISIBLE);
            metricsDivider.setVisibility(View.GONE);
            metricsContainer.setVisibility(View.GONE);
        }

        if (!err.isEmpty() && !gwOnline) {
            errorBannerView.setText(err);
            errorBannerView.setVisibility(View.VISIBLE);
        } else {
            errorBannerView.setVisibility(View.GONE);
        }

        authorizeVpnBtn.setVisibility(vpnPending ? View.VISIBLE : View.GONE);

        if (running) {
            connectBtn.setEnabled(true);
            connectBtn.setAlpha(1.0f);
            connectBtn.setText("断开连接");
            connectBtn.setBackground(rounded(gwOnline ? cRed : cOrange, 16));
        } else {
            connectBtn.setEnabled(valid);
            connectBtn.setAlpha(valid ? 1.0f : 0.45f);
            connectBtn.setText("连接");
            connectBtn.setBackground(rounded(cBrand, 16));
        }

    }

    private static String formatDuration(long totalSeconds) {
        long h = totalSeconds / 3600L;
        long m = (totalSeconds % 3600L) / 60L;
        long s = totalSeconds % 60L;
        return String.format(Locale.ROOT, "%02d:%02d:%02d", h, m, s);
    }

    @Override public void onRequestPermissionsResult(int request, String[] permissions, int[] results) {
        super.onRequestPermissionsResult(request, permissions, results);
        if (request == REQUEST_NOTIFICATIONS && pendingConnectToken != null) {
            launchConnection(pendingConnectToken);
        }
    }

    @Override protected void onActivityResult(int request, int result, Intent data) {
        super.onActivityResult(request, result, data);
        if (request == REQUEST_UNKNOWN_SOURCES) {
            if (installPath != null && !installPath.isEmpty() && getPackageManager().canRequestPackageInstalls()) {
                prepareInstallation();
            } else finish();
            return;
        }
        if (request == REQUEST_VPN_PERMISSION) {
            if (result == RESULT_OK && FastP2PService.running) {
                startForegroundService(new Intent(this, FastP2PService.class).setAction(FastP2PService.RECONFIGURE));
            }
            refreshUi();
            return;
        }
        if (request == REQUEST_EXPORT_LOG_SAF && result == RESULT_OK && data != null && data.getData() != null) {
            final Uri target = data.getData();
            new Thread(() -> {
                try {
                    AppLog.writeToUri(getApplicationContext(), target);
                    runOnUiThread(() -> showExportNotice("已导出 fastp2p.log"));
                } catch (IOException error) {
                    runOnUiThread(() -> showExportNotice("导出日志失败：" + error.getMessage()));
                }
            }, "fastp2p-export-log-saf").start();
        }
    }
}
