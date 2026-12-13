// Live (VNC) session widget of interactive reports. Served as a static file so that the
// report page can run under a Content-Security-Policy without inline scripts.
(function () {
    var widget = document.getElementById('interactive-widget');
    if (!widget) return;
    // new reports carry the task on the widget, older ones only on the report page
    var split = document.querySelector('.up-report-split');
    var TASK = widget.getAttribute('data-task') || (split && split.getAttribute('data-task')) || '';
    if (!/^[0-9a-f-]{36}$/.test(TASK)) return;
    var host = window.location.hostname || 'localhost';
    var proto = window.location.protocol;
    var pollInterval = null;

    function renderSessionEnded(info) {
        if (pollInterval) { clearInterval(pollInterval); pollInterval = null; }
        var dot = document.getElementById('live-indicator-dot');
        if (dot) { dot.style.background = '#64748b'; dot.style.boxShadow = 'none'; dot.style.animation = 'none'; }
        var title = document.getElementById('live-status-title');
        if (title) { title.textContent = 'Sessione VNC Conclusa'; }
        var sInfo = document.getElementById('live-session-info');
        if (sInfo) { sInfo.innerHTML = '<span style="color:#64748b;">Analisi: ' + TASK.substring(0, 8) + '</span>'; }
        var actions = document.getElementById('interactive-actions');
        if (actions) { actions.style.display = 'none'; }
        var frame = document.getElementById('novnc-frame');
        if (frame) { frame.remove(); }

        var videoBlock = '';
        if (info && (info.has_video || info.video_url)) {
            var vUrl = info.video_url || ('/api/v1/tasks/' + TASK + '/video');
            videoBlock = '<div style="margin-top:24px;width:100%;max-width:800px;text-align:left;">' +
                '<div style="font-weight:600;color:#f1f5f9;margin-bottom:8px;font-size:14px;display:flex;align-items:center;justify-content:space-between;">' +
                    '<span>🎥 Video Registrazione Sessione VNC</span>' +
                    '<a href="' + vUrl + '" download="' + TASK + '_session.mp4" class="up-iw-btn-secondary" style="font-size:11px;padding:3px 8px;">⬇ Scarica MP4</a>' +
                '</div>' +
                '<video controls style="width:100%;border-radius:8px;background:#000;border:1px solid #334155;max-height:480px;" preload="metadata">' +
                    '<source src="' + vUrl + '" type="video/mp4">' +
                    'Il browser non supporta la riproduzione del video.' +
                '</video>' +
            '</div>';
        }

        var container = document.getElementById('vnc-container');
        if (container) {
            // the 720px frame was for the live view; the summary only needs its own height
            container.style.height = 'auto';
            container.style.aspectRatio = 'auto';
            container.style.background = 'transparent';
            container.innerHTML =
                '<div class="up-session-ended-box">' +
                    '<div class="up-session-ended-icon">✓</div>' +
                    '<h4 style="color:#f1f5f9;margin-bottom:8px;font-size:18px;font-weight:600;">Sessione VNC Conclusa</h4>' +
                    '<p style="color:#94a3b8;font-size:13px;max-width:540px;line-height:1.5;margin-bottom:0;">' +
                        'La sessione interattiva VNC per questa analisi <code style="color:#818cf8;background:#1e293b;padding:2px 6px;border-radius:4px;">' + TASK + '</code> è terminata. Il browser è stato chiuso e lo stato finale è salvato.' +
                    '</p>' +
                    videoBlock +
                '</div>';
        }
    }

    function checkStatus() {
        fetch('/live_interact/' + TASK + '/status', {
            headers: { 'Accept': 'application/json' },
            credentials: 'same-origin'
        })
        .then(function(r) { return r.json(); })
        .then(function(resp) {
            if (resp && (resp.status === 'ended' || resp.active === false)) {
                renderSessionEnded(resp);
            }
        })
        .catch(function() {
            // Ignore transient network errors
        });
    }

    function initSession() {
        var frame = document.getElementById('novnc-frame');
        var newtab = document.getElementById('btn-newtab');
        var sInfo = document.getElementById('live-session-info');

        fetch('/live_interact/' + TASK + '/status', {
            headers: { 'Accept': 'application/json' },
            credentials: 'same-origin'
        })
        .then(function(r) { return r.json(); })
        .then(function(resp) {
            if (resp && (resp.status === 'ended' || resp.active === false)) {
                renderSessionEnded(resp);
                return;
            }
            if (!resp || !resp.vnc_token || !resp.vnc_port) {
                if (sInfo) { sInfo.textContent = 'Session unavailable'; }
                return;
            }
            var port = resp.vnc_port;
            var socketPath = encodeURIComponent('websockify?token=' + resp.vnc_token);
            var vncUrl = proto + '//' + host + ':' + port + '/vnc.html?autoconnect=true&resize=scale&reconnect=false&path=' + socketPath;
            if (frame) { frame.src = vncUrl; }
            if (newtab) { newtab.href = vncUrl; }
            if (sInfo) { sInfo.innerHTML = '<span style="color:#818cf8;font-weight:600;">Porta ' + port + '</span> &bull; Analisi: ' + TASK.substring(0, 8); }
            pollInterval = setInterval(checkStatus, 4000);
        })
        .catch(function() {
            if (sInfo) { sInfo.textContent = 'Unable to authorize session'; }
        });
    }

    window.toggleVncFullscreen = function() {
        var el = document.getElementById('vnc-container');
        if (!el) return;
        if (!document.fullscreenElement) {
            if (el.requestFullscreen) { el.requestFullscreen(); }
            else if (el.webkitRequestFullscreen) { el.webkitRequestFullscreen(); }
        } else {
            if (document.exitFullscreen) { document.exitFullscreen(); }
        }
    };

    window.finishLiveSession = function() {
        if (!confirm('Confermi di voler terminare la sessione interattiva VNC e salvare lo stato finale?')) return;
        var btn = document.getElementById('btn-finish');
        if (btn) {
            btn.disabled = true;
            btn.textContent = 'Chiusura in corso…';
        }
        var title = document.getElementById('live-status-title');
        if (title) { title.textContent = 'Chiusura sessione…'; }
        var dot = document.getElementById('live-indicator-dot');
        if (dot) {
            dot.style.background = '#f59e0b';
            dot.style.boxShadow = '0 0 8px #f59e0b';
        }

        if (pollInterval) { clearInterval(pollInterval); pollInterval = null; }

        var frame = document.getElementById('novnc-frame');
        if (frame) { frame.remove(); }

        var container = document.getElementById('vnc-container');
        if (container) {
            container.style.height = 'auto';
            container.style.aspectRatio = 'auto';
            container.style.background = 'transparent';
            container.innerHTML =
                '<div class="up-session-ended-box">' +
                    '<div class="up-session-ended-icon" style="border-color:#f59e0b;color:#f59e0b;">⏳</div>' +
                    '<h4 style="color:#f1f5f9;margin-bottom:8px;font-size:18px;">Salvataggio stato finale…</h4>' +
                    '<p style="color:#94a3b8;font-size:13px;">Finalizzazione della sessione VNC e generazione del report.</p>' +
                '</div>';
        }

        fetch('/live_interact/' + TASK, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            credentials: 'same-origin',
            body: JSON.stringify({ action: 'close' })
        })
        .then(function() {
            setTimeout(function() {
                window.location.reload();
            }, 1200);
        })
        .catch(function() {
            setTimeout(function() {
                window.location.reload();
            }, 1200);
        });
    };

    function bindButtons() {
        var full = document.getElementById('btn-fullscreen');
        if (full) full.addEventListener('click', window.toggleVncFullscreen);
        var finish = document.getElementById('btn-finish');
        if (finish) finish.addEventListener('click', window.finishLiveSession);
    }

    function start() {
        bindButtons();
        initSession();
    }

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', start);
    } else {
        start();
    }
})();
