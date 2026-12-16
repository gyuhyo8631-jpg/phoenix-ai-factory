package com.phoenixai.toolshub;

import android.annotation.SuppressLint;
import android.app.Activity;
import android.app.DownloadManager;
import android.content.ActivityNotFoundException;
import android.content.Context;
import android.content.Intent;
import android.content.res.ColorStateList;
import android.graphics.drawable.GradientDrawable;
import android.net.ConnectivityManager;
import android.net.NetworkInfo;
import android.net.Uri;
import android.os.Bundle;
import android.os.Environment;
import android.view.Gravity;
import android.view.View;
import android.view.Window;
import android.webkit.CookieManager;
import android.webkit.DownloadListener;
import android.webkit.WebChromeClient;
import android.webkit.WebResourceError;
import android.webkit.WebResourceRequest;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.widget.Button;
import android.widget.FrameLayout;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.TextView;
import android.widget.Toast;

/**
 * PHOENIX AI 툴 허브 (https://ai.phoenix-uos.com/tools/) 를 감싸는 앱.
 *
 * - 인터넷이 있으면 항상 최신 /tools/ 페이지를 불러온다.
 * - 인터넷이 없거나 페이지를 못 받으면 앱에 들어 있는 저장본(assets/index.html)을 연다.
 * - 같은 사이트(ai.phoenix-uos.com) 안의 링크는 앱 안에서 열고,
 *   외부 제휴 링크(Systeme.io·ElevenLabs 등)와 전화·메일 링크는 기본 브라우저/앱으로 넘긴다.
 * - APK 받기·아이폰 설치 안내 같은 웹 전용 버튼([data-web-only])은 앱 안에서 숨긴다.
 */
public class MainActivity extends Activity {

    private static final String HOME_URL = "https://ai.phoenix-uos.com/tools/";
    private static final String HOST = "ai.phoenix-uos.com";
    private static final String OFFLINE_URL = "file:///android_asset/index.html";
    private static final int BG = 0xFF07080D;
    private static final int FG = 0xFFEEF1F7;
    private static final int MUTED = 0xFF9AA3B6;
    private static final int ACCENT = 0xFFFF7A45;

    private WebView web;
    private ProgressBar progress;
    private LinearLayout errorPanel;
    private boolean showingOffline = false;

    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        Window win = getWindow();
        win.setStatusBarColor(BG);
        win.setNavigationBarColor(BG);

        FrameLayout root = new FrameLayout(this);
        root.setBackgroundColor(BG);

        web = new WebView(this);
        configure(web);
        root.addView(web, new FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT, FrameLayout.LayoutParams.MATCH_PARENT));

        progress = new ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal);
        progress.setMax(100);
        progress.setProgressTintList(ColorStateList.valueOf(ACCENT));
        progress.setBackgroundColor(android.graphics.Color.TRANSPARENT);
        FrameLayout.LayoutParams pp = new FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT, Math.max(1, dp(3)));
        pp.gravity = Gravity.TOP;
        root.addView(progress, pp);

        errorPanel = buildErrorPanel();
        errorPanel.setVisibility(View.GONE);
        root.addView(errorPanel, new FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT, FrameLayout.LayoutParams.MATCH_PARENT));

        setContentView(root);

        if (hasNetwork()) {
            web.loadUrl(HOME_URL);
        } else {
            openOffline(true);
        }
    }

    /* ---------------------------------------------------------------- WebView 설정 */

    @SuppressLint("SetJavaScriptEnabled")
    private void configure(WebView w) {
        WebSettings s = w.getSettings();
        s.setJavaScriptEnabled(true);
        s.setDomStorageEnabled(true);
        s.setDatabaseEnabled(true);
        s.setLoadWithOverviewMode(true);
        s.setUseWideViewPort(true);
        s.setSupportZoom(false);
        s.setBuiltInZoomControls(false);
        s.setDisplayZoomControls(false);
        s.setCacheMode(WebSettings.LOAD_DEFAULT);
        s.setMixedContentMode(WebSettings.MIXED_CONTENT_NEVER_ALLOW);
        s.setAllowFileAccess(true);
        s.setUserAgentString(s.getUserAgentString() + " PhoenixToolsHub/1.0");
        w.setBackgroundColor(BG);
        w.setOverScrollMode(View.OVER_SCROLL_NEVER);
        CookieManager.getInstance().setAcceptCookie(true);

        w.setWebViewClient(new WebViewClient() {
            @Override
            public boolean shouldOverrideUrlLoading(WebView view, WebResourceRequest request) {
                return route(request.getUrl());
            }

            @SuppressWarnings("deprecation")
            @Override
            public boolean shouldOverrideUrlLoading(WebView view, String url) {
                return route(Uri.parse(url));
            }

            @Override
            public void onPageFinished(WebView view, String url) {
                progress.setVisibility(View.GONE);
                hideWebOnlyControls();
            }

            @Override
            public void onReceivedError(WebView view, WebResourceRequest request, WebResourceError error) {
                if (request.isForMainFrame() && !showingOffline) {
                    openOffline(true);
                }
            }
        });

        w.setWebChromeClient(new WebChromeClient() {
            @Override
            public void onProgressChanged(WebView view, int newProgress) {
                progress.setProgress(newProgress);
                progress.setVisibility(newProgress >= 100 ? View.GONE : View.VISIBLE);
            }
        });

        w.setDownloadListener(new DownloadListener() {
            @Override
            public void onDownloadStart(String url, String userAgent, String contentDisposition,
                                        String mimeType, long contentLength) {
                startDownload(url, contentDisposition, mimeType);
            }
        });
    }

    /**
     * 같은 사이트(ai.phoenix-uos.com)의 http(s) 링크는 앱 안에서 연다(false).
     * 그 밖의 외부 제휴 링크(http/https)와 전화·메일 링크는 기본 브라우저/앱으로 넘긴다(true).
     */
    private boolean route(Uri uri) {
        if (uri == null) {
            return false;
        }
        String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase();
        String host = uri.getHost() == null ? "" : uri.getHost().toLowerCase();
        if ((scheme.equals("http") || scheme.equals("https")) && HOST.equals(host)) {
            return false;
        }
        try {
            Intent intent = new Intent(Intent.ACTION_VIEW, uri);
            if (!(scheme.equals("http") || scheme.equals("https"))) {
                intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
            }
            startActivity(intent);
        } catch (ActivityNotFoundException e) {
            toast("이 링크를 열 수 있는 브라우저가 없습니다");
        } catch (Exception e) {
            toast("이 링크를 열지 못했습니다");
        }
        return true;
    }

    /* ---------------------------------------------------------------- 다운로드 */

    private void startDownload(String url, String contentDisposition, String mimeType) {
        if (url == null) {
            return;
        }
        if (url.startsWith("blob:") || url.startsWith("data:")) {
            toast("이 저장은 브라우저에서 눌러주세요");
            return;
        }
        try {
            String name = android.webkit.URLUtil.guessFileName(url, contentDisposition, mimeType);
            DownloadManager.Request req = new DownloadManager.Request(Uri.parse(url));
            req.setTitle(name);
            req.setDescription("PHOENIX AI 툴 허브");
            if (mimeType != null && !mimeType.isEmpty()) {
                req.setMimeType(mimeType);
            }
            req.setNotificationVisibility(DownloadManager.Request.VISIBILITY_VISIBLE_NOTIFY_COMPLETED);
            req.setDestinationInExternalPublicDir(Environment.DIRECTORY_DOWNLOADS, name);
            DownloadManager dm = (DownloadManager) getSystemService(Context.DOWNLOAD_SERVICE);
            dm.enqueue(req);
            toast("내려받는 중 · 알림을 내려 확인하세요");
        } catch (Exception e) {
            toast("내려받지 못했습니다 · 브라우저에서 다시 시도해 주세요");
        }
    }

    /* ---------------------------------------------------------------- 오프라인 */

    @SuppressWarnings("deprecation")
    private boolean hasNetwork() {
        try {
            ConnectivityManager cm = (ConnectivityManager) getSystemService(Context.CONNECTIVITY_SERVICE);
            if (cm == null) {
                return true;
            }
            NetworkInfo info = cm.getActiveNetworkInfo();
            return info != null && info.isConnected();
        } catch (Exception e) {
            return true;
        }
    }

    private void openOffline(boolean fromError) {
        showingOffline = true;
        try {
            getAssets().open("index.html").close();
        } catch (Exception e) {
            showError();
            return;
        }
        errorPanel.setVisibility(View.GONE);
        web.loadUrl(OFFLINE_URL);
        if (fromError) {
            toast("인터넷에 연결하지 못해 저장된 페이지를 엽니다");
        }
    }

    private void showError() {
        errorPanel.setVisibility(View.VISIBLE);
    }

    /* ---------------------------------------------------------------- 화면 구성 */

    private LinearLayout buildErrorPanel() {
        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setGravity(Gravity.CENTER);
        box.setBackgroundColor(BG);
        box.setPadding(dp(28), dp(28), dp(28), dp(28));

        TextView title = new TextView(this);
        title.setText("툴 허브에 연결하지 못했습니다");
        title.setTextColor(FG);
        title.setTextSize(19);
        title.setGravity(Gravity.CENTER);

        TextView body = new TextView(this);
        body.setText("인터넷 연결을 확인하고 다시 시도해 주세요.\n연결이 없어도 앱에 저장된 페이지는 열 수 있습니다.");
        body.setTextColor(MUTED);
        body.setTextSize(13);
        body.setGravity(Gravity.CENTER);
        body.setPadding(0, dp(10), 0, dp(24));

        Button retry = pill("다시 시도", ACCENT, BG);
        retry.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                errorPanel.setVisibility(View.GONE);
                showingOffline = false;
                web.loadUrl(HOME_URL);
            }
        });

        Button offline = pill("저장된 페이지 열기", 0xFF1A1420, FG);
        LinearLayout.LayoutParams op = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        op.topMargin = dp(10);
        offline.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                openOffline(false);
            }
        });

        box.addView(title);
        box.addView(body);
        box.addView(retry);
        box.addView(offline, op);
        return box;
    }

    private Button pill(String label, int bg, int fg) {
        Button b = new Button(this);
        b.setText(label);
        b.setAllCaps(false);
        b.setTextColor(fg);
        b.setTextSize(14);
        GradientDrawable shape = new GradientDrawable();
        shape.setColor(bg);
        shape.setCornerRadius(dp(22));
        b.setBackground(shape);
        b.setPadding(dp(22), dp(10), dp(22), dp(10));
        b.setMinHeight(0);
        b.setMinimumHeight(0);
        b.setMinWidth(0);
        b.setMinimumWidth(0);
        return b;
    }

    /** APK 받기·아이폰 설치 안내 같은 웹 전용 버튼([data-web-only])은 앱 안에서 숨긴다. */
    private void hideWebOnlyControls() {
        if (web == null) {
            return;
        }
        web.evaluateJavascript(
                "(function(){try{var e=document.querySelectorAll('[data-web-only]');"
                        + "for(var i=0;i<e.length;i++){e[i].style.display='none';}}catch(x){}})();",
                null);
    }

    private int dp(int value) {
        return Math.round(value * getResources().getDisplayMetrics().density);
    }

    private void toast(String message) {
        Toast.makeText(this, message, Toast.LENGTH_SHORT).show();
    }

    /* ---------------------------------------------------------------- 뒤로 가기 */

    @Override
    @SuppressWarnings("deprecation")
    public void onBackPressed() {
        if (web != null && web.canGoBack()) {
            web.goBack();
            return;
        }
        super.onBackPressed();
    }

    @Override
    protected void onPause() {
        super.onPause();
        if (web != null) {
            web.onPause();
            web.pauseTimers();
        }
    }

    @Override
    protected void onResume() {
        super.onResume();
        if (web != null) {
            web.resumeTimers();
            web.onResume();
        }
    }

    @Override
    protected void onDestroy() {
        if (web != null) {
            web.loadUrl("about:blank");
            web.destroy();
            web = null;
        }
        super.onDestroy();
    }
}
