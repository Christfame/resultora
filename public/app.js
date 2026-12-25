// ============================================================
// Resultora — complete app: accounts, Gmail connect (send-only
// by default; reply reading only after an explicit reconnect),
// research, approved sending, follow-ups, replies, reports,
// free check, Test the AI, feedback, settings and owner page.
// A person approves and taps Send for every email.
//
// The app talks only to its own Worker API (/api/*, same origin),
// backed by Cloudflare D1. All safety rules are enforced on the
// server; this file only shows what the server allows.
// ============================================================
(function () {
  "use strict";

  // Same-origin JSON API. The session cookie is HttpOnly, so
  // this file never sees a token or a password after sending it.
  function api(path, options) {
    options = options || {};
    return fetch(path, {
      method: options.method || "GET",
      headers: { "Content-Type": "application/json" },
      body: options.body ? JSON.stringify(options.body) : undefined,
      credentials: "same-origin",
    }).then(function (res) {
      return res.json().catch(function () { return {}; }).then(function (data) {
        if (!res.ok || data.ok === false) {
          throw new Error(data.error || "Something went wrong. Please try again.");
        }
        return data;
      });
    });
  }

  var state = {
    profile: null,     // own profile from /api/me (null = logged out)
    settings: null,    // team_settings row (approved members)
    team: [],          // profiles list (approved members)
    gmails: [],        // own gmail_accounts rows only
    gmailSetup: false, // Google secrets present on the server?
    busyGmail: null,   // gmail id with a test/disconnect running
    businesses: [],    // team-visible researched businesses
    runs: [],          // recent research runs
    ideasData: null,   // niches + ideas library from /api/ideas
    dashboard: null, reports: null, followUps: [], replies: [],
    feedback: [], lessons: [], sessions: [],
    freeCheck: null, testAi: null, busyAction: null, busyDraft: null,
    busyResearch: false, busyBulk: null,
    researchForm: { niche: "Restaurants", own_niche: "", city: "",
                    country: "", count: 10, need: "any",
                    sources: ["overture", "openstreetmap", "registers"] },
    page: "dashboard",
    authMode: "login", // or "signup"
    message: null,     // {kind: good|warn|error, text}
    busy: false,
    menuOpen: false,
  };

  var app = document.getElementById("app");

  var PAGES = [
    { id: "dashboard", label: "Dashboard" },
    { id: "starthere", label: "Start here" },
    { id: "gmails", label: "Gmail accounts" },
    { id: "team", label: "Team" },
    { id: "replies", label: "Replies" },
    { id: "businesses", label: "Businesses" },
    { id: "ideas", label: "Ideas library" },
    { id: "freecheck", label: "Free check" },
    { id: "testai", label: "Test the AI" },
    { id: "reports", label: "Reports" },
    { id: "settings", label: "Settings" },
    { id: "feedback", label: "Feedback" },
    { id: "mypage", label: "My page", ownerOnly: true },
  ];


  // ----------------------------------------------------------
  // Small helpers
  // ----------------------------------------------------------

  function esc(value) {
    return String(value == null ? "" : value)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function firstName() {
    var name = (state.profile && state.profile.name) || "";
    return name.trim().split(/\s+/)[0] || "there";
  }

  function isOwner() {
    return !!(state.profile && state.profile.role === "owner" &&
              state.profile.status === "approved");
  }

  function teamLink() {
    return window.location.origin + window.location.pathname;
  }

  function setMessage(kind, text) {
    state.message = text ? { kind: kind, text: text } : null;
  }

  function messageHtml() {
    if (!state.message) return "";
    return '<div class="notice ' + esc(state.message.kind) + '" role="status">' +
      esc(state.message.text) + "</div>";
  }

  function friendlyError(error) {
    return (error && error.message) || "Something went wrong. Please try again.";
  }

  // ----------------------------------------------------------
  // Data loading
  // ----------------------------------------------------------

  function refresh() {
    return api("/api/me").then(function (data) {
      state.profile = data.profile;
      state.settings = data.settings;
      state.gmailSetup = !!data.gmail_setup;
      if (state.profile && state.profile.status === "approved") {
        return Promise.all([api("/api/team"), api("/api/gmail-accounts"),
                            api("/api/businesses"), api("/api/ideas"),
                            api("/api/dashboard"), api("/api/reports"),
                            api("/api/follow-ups"), api("/api/replies"),
                            api("/api/feedback"), api("/api/lessons"),
                            api("/api/me/sessions")])
          .then(function (results) {
            state.team = results[0].team || [];
            state.gmails = results[1].gmail_accounts || [];
            state.gmailSetup = !!results[1].gmail_setup;
            state.businesses = results[2].businesses || [];
            state.runs = results[2].runs || [];
            state.ideasData = results[3];
            state.dashboard = results[4];
            state.reports = results[5];
            state.followUps = results[6].follow_ups || [];
            state.replies = results[7].replies || [];
            state.feedback = results[8].feedback || [];
            state.lessons = results[9].lessons || [];
            state.sessions = results[10].sessions || [];
          });
      }
      state.settings = null; state.team = []; state.gmails = [];
      state.businesses = []; state.runs = []; state.ideasData = null;
      state.dashboard = null; state.reports = null; state.followUps = [];
      state.replies = []; state.feedback = []; state.lessons = [];
      return null;
    }).then(render).catch(function (error) {
      // Not logged in yet is normal, not an error to shout about.
      if (/log in first/i.test(error.message)) {
        state.profile = null; state.settings = null;
        state.team = []; state.gmails = [];
        state.businesses = []; state.runs = []; state.ideasData = null;
      } else {
        setMessage("error", friendlyError(error));
      }
      render();
    });
  }

  // ----------------------------------------------------------
  // Screens before approval
  // ----------------------------------------------------------

  function centerCard(inner) {
    app.innerHTML =
      '<main class="center-wrap"><section class="card auth-card">' +
      '<div class="brand"><span class="brand-mark">R</span><span>Resultora</span></div>' +
      messageHtml() + inner +
      "</section></main>";
  }

  function renderAuth() {
    var signup = state.authMode === "signup";
    centerCard(
      "<h1>" + (signup ? "Create your account" : "Welcome back") + "</h1>" +
      '<p class="muted">' +
        (signup
          ? "The owner must approve you before you can see anything inside."
          : "Log in to your Resultora account.") +
      "</p>" +
      '<form id="auth-form">' +
        (signup
          ? '<label for="name">Your name</label>' +
            '<input id="name" name="name" autocomplete="name" required>'
          : "") +
        '<label for="email">Email</label>' +
        '<input id="email" name="email" type="email" autocomplete="email" required>' +
        '<label for="password">Password</label>' +
        '<input id="password" name="password" type="password" ' +
          'autocomplete="' + (signup ? "new-password" : "current-password") + '" required>' +
        (signup ? '<p class="muted small">Use at least 8 characters.</p>' : "") +
        '<button class="btn" type="submit" ' + (state.busy ? "disabled" : "") + ">" +
          (state.busy ? "Please wait…" : signup ? "Create account" : "Log in") +
        "</button>" +
      "</form>" +
      '<p style="margin-top:18px">' +
        (signup
          ? 'Already have an account? <a href="#" data-action="auth-switch" data-mode="login">Log in</a>'
          : 'New to the team? <a href="#" data-action="auth-switch" data-mode="signup">Create account</a>') +
      "</p>" +
      '<p class="muted small" style="margin-top:14px">' +
        '<a href="/privacy">Privacy policy</a> — what Resultora collects and why.</p>'
    );
  }

  function renderPending() {
    centerCard(
      "<h1>Waiting for approval</h1>" +
      "<p>Hello " + esc(firstName()) + ". Your account is made.</p>" +
      '<p class="muted">The owner must approve you before you can see anything inside Resultora. ' +
      "Please ask the owner to approve <strong>" + esc(state.profile.email) + "</strong> on the Team page.</p>" +
      '<div class="btn-row">' +
        '<button class="btn" data-action="refresh">Check again</button>' +
        '<button class="btn secondary" data-action="logout">Log out</button>' +
      "</div>"
    );
  }

  function renderRejected() {
    centerCard(
      "<h1>Not approved</h1>" +
      '<p class="muted">The owner did not approve this account, so there is nothing to see here. ' +
      "If this is a mistake, please talk to the owner.</p>" +
      '<button class="btn secondary" data-action="logout">Log out</button>'
    );
  }

  function renderMustChange() {
    centerCard(
      "<h1>Change your password</h1>" +
      '<p class="muted">The owner set a temporary password for you. ' +
      "Please choose your own password now.</p>" +
      '<form id="must-change-form">' +
      '<label for="current-password">Temporary password</label>' +
      '<input id="current-password" name="current_password" type="password" autocomplete="current-password" required>' +
      '<label for="new-password">New password</label>' +
      '<input id="new-password" name="new_password" type="password" autocomplete="new-password" required>' +
      '<p class="muted small">Use at least 8 characters.</p>' +
      '<button class="btn" type="submit">Save new password</button></form>' +
      '<div class="btn-row"><button class="btn secondary" data-action="logout">Log out</button></div>'
    );
  }

  // ----------------------------------------------------------
  // Approved shell + pages
  // ----------------------------------------------------------

  function navHtml() {
    var items = PAGES.filter(function (p) {
      return !p.ownerOnly || isOwner();
    }).map(function (p) {
      return '<button class="nav-btn' + (state.page === p.id ? " active" : "") +
        '" data-action="nav" data-page="' + p.id + '">' + esc(p.label) +
        "" + "</button>";
    }).join("");

    return '<aside class="side">' +
      '<div class="brand"><span class="brand-mark">R</span><span>Resultora</span></div>' +
      '<p class="who">' + esc(state.profile.name || state.profile.email) +
        "<br>" + esc(state.profile.email) +
        (isOwner() ? ' <span class="badge green">owner</span>' : "") + "</p>" +
      '<button class="menu-toggle" data-action="menu">Menu</button>' +
      '<nav class="' + (state.menuOpen ? "open" : "") + '">' + items + "</nav>" +
      '<div class="spacer"></div>' +
      '<button class="nav-btn" data-action="logout">Log out</button>' +
      "</aside>";
  }

  function statusBadges() {
    if (!state.settings) return "";
    var sending = state.settings.real_sending
      ? '<span class="badge amber">Real sending: ON</span>'
      : '<span class="badge green">Real sending: Off</span>';
    var paused = state.settings.paused
      ? ' <span class="badge red">Paused for everyone</span>' : "";
    return "<p>" + sending + paused + "</p>";
  }

  function pageDashboard() {
    var d = state.dashboard || { totals: {}, mine: {} };
    var t = d.totals || {}, mine = d.mine || {};
    var connected = state.gmails.filter(function (g) { return g.status === "connected"; });
    var nextStep = connected.length === 0
      ? "<strong>Next step:</strong> connect your first Gmail on the <strong>Gmail accounts</strong> page."
      : connected.every(function (g) { return !g.last_test_at; })
        ? "<strong>Next step:</strong> send yourself a test email from <strong>Gmail accounts</strong>."
        : d.new_replies > 0
          ? "<strong>Next step:</strong> you have " + d.new_replies + " new repl" + (d.new_replies === 1 ? "y" : "ies") + " waiting on the <strong>Replies</strong> page."
          : d.followups_due > 0
            ? "<strong>Next step:</strong> " + d.followups_due + " follow-up(s) are due. Approve each one on the <strong>Replies</strong> page before sending."
            : d.approved_ready > 0
              ? "<strong>Next step:</strong> " + d.approved_ready + " approved message(s) are ready. Choose your Gmail on <strong>Businesses</strong> and tap Send."
              : state.businesses.length === 0
                ? "<strong>Next step:</strong> pick a niche and a city on <strong>Businesses</strong> and start research."
                : "<strong>Next step:</strong> review drafts on <strong>Businesses</strong>, or research more businesses.";
    function stat(n, label, page) {
      return '<section class="card"><div class="stat">' + (n || 0) + '</div><p class="muted">' + label + "</p>" +
        (page ? '<div class="btn-row"><button class="btn small-btn" data-action="nav" data-page="' + page + '">Open</button></div>' : "") + "</section>";
    }
    return "<h1>Hello, " + esc(firstName()) + "</h1>" + statusBadges() +
      '<section class="card"><h2>Your next step</h2><p>' + nextStep + "</p>" +
      '<div class="btn-row"><button class="btn small-btn" data-action="nav" data-page="starthere">Open Start here</button>' +
      '<button class="btn small-btn secondary" data-action="check-replies">Check replies now</button></div></section>' +
      '<div class="grid">' +
        stat(t.researched, "businesses researched by the team", "businesses") +
        stat(t.sent, "emails sent (approved by a person)", "reports") +
        stat(d.new_replies, "your new replies waiting", "replies") +
        stat(d.followups_due, "your follow-ups due", "replies") +
        stat(connected.length + " / 10", "your connected Gmails", "gmails") +
        (isOwner() ? stat(d.pending_team, "people waiting for your approval", "team") : "") +
      "</div>" +
      '<section class="card"><h2>How Resultora works</h2>' +
      "<p>Pick a niche &rarr; find businesses &rarr; research each one &rarr; " +
      "the niche AI writes a unique message from that business's own problem &rarr; " +
      "you approve it and choose which Gmail sends it &rarr; follow-ups at 3, 7 and 14 days " +
      "and reply answers each need your approval too.</p>" +
      '<p class="muted">Conversation comes first, never a sales pitch. Nothing is ever sent without a person approving it.</p></section>';
  }

  function pageStartHere() {
    var connected = state.gmails.filter(function (g) { return g.status === "connected"; });
    var tested = connected.some(function (g) { return !!g.last_test_at; });
    var replyReading = connected.some(function (g) { return g.reply_reading; });
    var d = state.dashboard || { totals: {} };
    var steps = [
      ["Connect a Gmail", "Connect one of your own Gmails. Only you can see or use it. Up to 10. Normal connect is send-only.",
       connected.length ? ["Done", "green"] : ["Do this now", "amber"], "gmails"],
      ["Send yourself a test email", "Resultora sends a test from your Gmail to that same Gmail.",
       tested ? ["Done", "green"] : connected.length ? ["Do this now", "amber"] : ["After step 1", ""], "gmails"],
      ["Enable reply reading (your choice)", "On Gmail accounts, tap Enable reply reading for one Gmail and reconnect it. Google will warn the app is not verified yet — only continue for resultora.christfame.workers.dev. Resultora then only opens replies to emails it sent.",
       replyReading ? ["Done", "green"] : ["Your choice", ""], "gmails"],
      ["Research businesses", "Pick a niche and city on Businesses. Check each draft, tick still open / independent / right person, and approve.",
       state.businesses.length ? ["Done", "green"] : ["Do this now", "amber"], "businesses"],
      ["Send and follow up", "Choose which Gmail sends each approved message. Follow-ups at 3, 7 and 14 days and every reply answer need your approval before sending.",
       (d.totals && d.totals.sent) ? ["Done", "green"] : ["After approval", ""], "replies"],
    ];
    return "<h1>Start here</h1>" +
      '<p class="muted">Five small steps. Do them in order.</p>' +
      steps.map(function (step, i) {
        return '<section class="card"><div class="row" style="border:0;padding:0">' +
          '<span class="step-num">' + (i + 1) + "</span>" +
          '<div style="flex:1;min-width:220px"><h3>' + esc(step[0]) + "</h3>" +
          '<p class="muted">' + esc(step[1]) + "</p>" +
          (step[2][0] !== "Done"
            ? '<div class="btn-row"><button class="btn small-btn" data-action="nav" data-page="' + step[3] + '">Open</button></div>' : "") +
          "</div>" +
          '<span class="badge ' + step[2][1] + '">' + esc(step[2][0]) + "</span>" +
          "</div></section>";
      }).join("");
  }

  function gmailDate(iso) {
    if (!iso) return "";
    var d = new Date(iso);
    return isNaN(d) ? "" : d.toLocaleDateString("en-GB",
      { day: "numeric", month: "short", year: "numeric" });
  }

  function pageGmails() {
    var paused = !!(state.settings && state.settings.paused);
    var rows = state.gmails.map(function (g) {
      var limitOptions = [5, 10, 20, 30, 50, 75, 100].map(function (n) {
        return '<option value="' + n + '"' +
          (g.daily_limit === n ? " selected" : "") + ">" + n + " a day</option>";
      }).join("");
      if ([5, 10, 20, 30, 50, 75, 100].indexOf(g.daily_limit) === -1) {
        limitOptions = '<option value="' + g.daily_limit + '" selected>' +
          g.daily_limit + " a day</option>" + limitOptions;
      }
      var isConnected = g.status === "connected";
      var busy = state.busyGmail === g.id;
      var details = [];
      if (isConnected && g.connected_at) details.push("connected " + gmailDate(g.connected_at));
      if (g.last_test_at) details.push("last test " + gmailDate(g.last_test_at));
      return '<div class="row"><div style="min-width:220px;flex:1">' +
        "<strong>" + esc(g.email) + "</strong><br>" +
        '<span class="badge' + (isConnected ? " green" : "") + '">' +
          esc(g.status.replace("_", " ")) + "</span> " +
        '<span class="badge">sent today ' + (g.sent_today || 0) + " / " +
          (g.effective_limit || g.daily_limit) + " today</span> " +
        (g.warmup_enabled
          ? '<span class="badge amber">' + esc(g.warmup_label || ("warm-up day " + g.warmup_day + " of 21")) + "</span>"
          : '<span class="badge">no warm-up</span>') + " " +
        (g.reply_reading
          ? '<span class="badge green">reply reading on</span>'
          : '<span class="badge">send-only</span>') +
        (details.length
          ? '<br><span class="muted small">' + esc(details.join(" · ")) + "</span>" : "") +
        (isConnected
          ? '<div class="btn-row" style="margin-top:10px">' +
            '<button class="btn small-btn" data-action="gmail-test" data-id="' + g.id + '"' +
              (busy || paused ? " disabled" : "") + ">" +
              (busy ? "Sending…" : "Send test to myself") + "</button>" +
            '<button class="btn small-btn danger" data-action="gmail-disconnect" data-id="' + g.id + '"' +
              (busy ? " disabled" : "") + ">Disconnect</button>" +
            (g.reply_reading ? "" :
              '<a class="btn small-btn secondary" href="/api/gmail/connect?mode=readonly&gmail_id=' +
              encodeURIComponent(g.id) + '">Enable reply reading</a>') +
            "</div>"
          : "") +
        '</div><div><label class="small" for="limit-' + g.id + '">Daily limit</label>' +
        '<select id="limit-' + g.id + '" data-gmail-limit="' + g.id + '">' +
        limitOptions + "</select>" +
        '<label class="check-row"><input type="checkbox" data-gmail-warmup="' + g.id + '"' +
          (g.warmup_enabled ? " checked" : "") + "> Warm-up (5 a day, growing over 21 days)</label>" +
        '<label class="small" for="warmday-' + g.id + '">Warm-up day</label>' +
        '<input id="warmday-' + g.id + '" type="number" min="0" max="21" value="' +
          (g.warmup_day || 0) + '" data-gmail-warmday="' + g.id + '">' +
        "</div></div>";
    }).join("");

    var connectBlock;
    if (!state.gmailSetup) {
      connectBlock =
        '<div class="notice warn" role="status">Gmail connect is not set up yet. ' +
        "The owner must add the Google secrets to Resultora first (see the README). " +
        "Nothing is broken — accounts still work.</div>" +
        '<button class="btn" disabled>Connect a Gmail</button>';
    } else if (state.gmails.length >= 10) {
      connectBlock =
        '<p class="muted">You have 10 Gmails, the maximum. Disconnect one before connecting another.</p>';
    } else {
      connectBlock =
        '<a class="btn" href="/api/gmail/connect">Connect a Gmail</a>';
    }

    return "<h1>Gmail accounts</h1>" +
      '<p class="muted">Your own Gmails, up to 10. Nobody else on the team can see or use them — ' +
      "not even the owner. That rule is enforced on the server.</p>" +
      (paused
        ? '<div class="notice warn" role="status">Paused for everyone: the owner has paused ' +
          "all sending, so even test emails to yourself wait until the pause is lifted.</div>"
        : "") +
      '<section class="card"><h2>Your Gmails (' + state.gmails.length + " of 10)</h2>" +
      (state.gmails.length
        ? rows
        : '<p class="muted">No Gmails connected yet.</p>') +
      connectBlock +
      '<div class="notice warn" role="status"><strong>About the Google warning:</strong> ' +
      "you sign in on Google's own page, and Resultora never sees your Gmail password. " +
      "Google may warn that the app is <strong>not verified yet</strong>. That warning is " +
      "expected until Google finishes verifying Resultora — it does not mean anything is broken.<br><br>" +
      "<strong>Only continue if BOTH of these are true:</strong><br>" +
      "1. The developer email shown is the team owner's email.<br>" +
      "2. It says <strong>“Go to resultora.christfame.workers.dev”</strong>.<br><br>" +
      "If both are true, tap <strong>Advanced</strong>, then " +
      "<strong>Go to resultora.christfame.workers.dev (unsafe)</strong>, then allow access. " +
      "<strong>Never continue</strong> if the app name or website is different — " +
      "that is a different app, not Resultora. Tap “Back to safety” instead.</div>" +
      '<p class="muted small">When you start outreach, you will choose which Gmail sends it. ' +
      'See the <a href="/privacy">privacy policy</a> for what Resultora collects and why.</p>' +
      '<p class="muted small">“Send test to myself” sends one email from that Gmail to that same Gmail only. ' +
      "It works even while Real sending is Off, and no business receives anything.</p>" +
      '<div class="notice warn" role="status"><strong>Reply reading is your choice:</strong> ' +
      "normal connect is <strong>send-only</strong>. Tapping <strong>Enable reply reading</strong> " +
      "reconnects that one Gmail and asks Google for permission to read mail, because replies " +
      "cannot be shown without it. Google may show the unverified-app warning again. " +
      "Resultora only opens replies in threads it sent — never your other email. " +
      "Disconnecting removes the permission.</div></section>";
  }

  function memberRow(m, ownerActions) {
    var badge = m.status === "approved"
      ? '<span class="badge green">approved</span>'
      : m.status === "pending"
        ? '<span class="badge amber">waiting</span>'
        : '<span class="badge red">rejected</span>';
    var actions = "";
    if (ownerActions && m.status === "pending") {
      actions = '<div class="btn-row">' +
        '<button class="btn small-btn" data-action="approve" data-id="' + m.id + '">Approve</button>' +
        '<button class="btn small-btn danger" data-action="reject" data-id="' + m.id + '">Reject</button></div>';
    } else if (ownerActions && m.status === "rejected") {
      actions = '<div class="btn-row">' +
        '<button class="btn small-btn secondary" data-action="approve" data-id="' + m.id + '">Approve instead</button>' +
        '<button class="btn small-btn danger" data-action="remove" data-id="' + m.id + '">Remove</button></div>';
    } else if (ownerActions && m.status === "approved" && m.role !== "owner") {
      actions = '<div class="btn-row">' +
        '<button class="btn small-btn secondary" data-action="reset-password" data-id="' + m.id + '">Set temporary password</button>' +
        '<button class="btn small-btn danger" data-action="reject" data-id="' + m.id + '">Remove access</button></div>';
    }
    return '<div class="row"><div style="min-width:220px;flex:1">' +
      "<strong>" + esc(m.name || "(no name)") + "</strong> " +
      (m.role === "owner" ? '<span class="badge green">owner</span> ' : "") + badge +
      '<br><span class="muted">' + esc(m.email) + "</span></div>" + actions + "</div>";
  }

  function pageTeam() {
    var pending = state.team.filter(function (m) { return m.status === "pending"; });
    var html = "<h1>Team</h1>" +
      '<p class="muted">' + state.team.length + " people on the team. " +
      "There is no member limit — as many people can join as the owner approves. " +
      "New people see nothing until the owner approves them. " +
      "Every approved member researches, approves and sends their own messages themselves; " +
      "the owner does not approve members' messages.</p>";

    if (isOwner()) {
      html += '<section class="card"><h2>Team link</h2>' +
        '<p class="muted">Send this one link to your team. Each person creates their own account, ' +
        "then you approve them here.</p>" +
        '<label for="team-link">Link</label>' +
        '<input id="team-link" readonly value="' + esc(teamLink()) + '">' +
        '<div class="btn-row"><button class="btn small-btn" data-action="copy-link">Copy link</button></div></section>';

      html += '<section class="card"><h2>Waiting for your approval (' + pending.length + ")</h2>" +
        (pending.length
          ? pending.map(function (m) { return memberRow(m, true); }).join("")
          : '<p class="muted">Nobody is waiting right now.</p>') +
        "</section>";
    }

    html += '<section class="card"><h2>Everyone</h2>' +
      state.team.map(function (m) { return memberRow(m, isOwner()); }).join("") +
      "</section>" +
      '<section class="card"><h2>Do-not-contact list</h2>' +
      '<p class="muted">When a business says stop, it is blocked for the whole team, for good. ' +
      "Stops are added automatically when a business replies “no thanks”, and nobody can remove them.</p>" +
      '<div class="btn-row"><button class="btn small-btn secondary" data-action="nav" data-page="reports">See stop count in Reports</button></div></section>';
    return html;
  }

  function pageSettings() {
    var s = state.settings || {};
    var services = (s.services || []).map(function (x) {
      return '<span class="badge">' + esc(x) + "</span> ";
    }).join("");
    var lessons = state.lessons.map(function (l) {
      return '<div class="row"><div style="flex:1;min-width:220px">' +
        (l.active ? "" : '<span class="badge red">undone</span> ') + esc(l.lesson) + "</div>" +
        (isOwner()
          ? '<button class="btn small-btn secondary" data-action="' +
            (l.active ? "lesson-undo" : "lesson-restore") + '" data-id="' + l.id + '">' +
            (l.active ? "Undo" : "Restore") + "</button>" : "") + "</div>";
    }).join("");
    var sessions = state.sessions.map(function (x) {
      return '<div class="row"><div style="flex:1">Logged in ' + esc(gmailDate(x.created_at)) +
        (x.current ? ' <span class="badge green">this device</span>' : "") +
        '<br><span class="muted small">Expires ' + esc(gmailDate(x.expires_at)) + "</span></div></div>";
    }).join("");
    return "<h1>Settings</h1>" + statusBadges() +
      '<section class="card"><h2>Your account</h2>' +
      '<form id="name-form"><label for="my-name">Your name</label>' +
      '<input id="my-name" name="name" value="' + esc(state.profile.name) + '" required>' +
      '<p class="muted small">Email: ' + esc(state.profile.email) +
      " &middot; Role: " + esc(state.profile.role) + "</p>" +
      '<button class="btn" type="submit">Save name</button></form>' +
      '<form id="password-form"><h3>Change password</h3>' +
      '<label for="current-password">Current password</label>' +
      '<input id="current-password" name="current_password" type="password" autocomplete="current-password" required>' +
      '<label for="new-password">New password</label>' +
      '<input id="new-password" name="new_password" type="password" autocomplete="new-password" required>' +
      '<button class="btn secondary" type="submit">Change password</button></form>' +
      "<h3>Your logins</h3>" + (sessions || '<p class="muted">No other logins.</p>') +
      '<div class="btn-row"><button class="btn small-btn secondary" data-action="logout-everywhere">Sign out everywhere else</button></div></section>' +
      '<section class="card"><h2>Business details</h2>' +
      "<p><strong>" + esc(s.business_name || "Resultora") + "</strong></p>" +
      '<p class="muted">' + esc(s.business_address || "No business address saved yet — sending is blocked until the owner adds the real address.") + "</p>" +
      '<p class="muted small">The business name and real address go at the end of every email. ' +
      (isOwner() ? "You can change them on My page." : "Only the owner can change them.") + "</p></section>" +
      '<section class="card"><h2>Services we can offer</h2><p>' + services + "</p>" +
      '<p class="muted small">If a business asks for something else, a person takes over — the AI never invents a service, price or promise.</p></section>' +
      '<section class="card"><h2>AI lessons (owner-approved)</h2>' +
      '<p class="muted">Lessons the owner approved. The AI follows active lessons in new drafts. Every lesson can be undone.</p>' +
      (lessons || '<p class="muted">No lessons yet.</p>') +
      (isOwner()
        ? '<form id="lesson-form"><label for="lesson-text">New lesson</label>' +
          '<input id="lesson-text" name="lesson" placeholder="e.g. Always ask about weekend bookings for restaurants" required>' +
          '<button class="btn" type="submit">Approve lesson</button></form>'
        : "") + "</section>";
  }

  function switchHtml(id, label, help, checked) {
    return '<div class="switch-row"><div style="flex:1;min-width:220px">' +
      "<h3>" + esc(label) + "</h3>" +
      '<p class="muted">' + esc(help) + "</p></div>" +
      '<label class="switch"><input type="checkbox" id="' + id + '"' +
      (checked ? " checked" : "") + '><span class="track"></span></label></div>';
  }

  function pageMyPage() {
    var s = state.settings || { real_sending: false, paused: false };
    var counts = { approved: 0, pending: 0, rejected: 0 };
    state.team.forEach(function (m) { counts[m.status] = (counts[m.status] || 0) + 1; });
    var d = state.dashboard || { totals: {} };
    var t = d.totals || {};
    var openFeedback = state.feedback.filter(function (f) { return f.status === "open"; }).length;
    return "<h1>My page</h1>" +
      '<p class="muted">Owner only. These switches are saved on the server and apply to the whole team.</p>' +
      '<div class="grid">' +
      '<section class="card"><div class="stat">' + (t.sent || 0) + '</div><p class="muted">emails sent</p></section>' +
      '<section class="card"><div class="stat">' + (t.replies || 0) + '</div><p class="muted">replies</p></section>' +
      '<section class="card"><div class="stat">' + (t.interested || 0) + '</div><p class="muted">interested</p></section>' +
      '<section class="card"><div class="stat">' + counts.pending + '</div><p class="muted">waiting for approval</p>' +
      (counts.pending ? '<div class="btn-row"><button class="btn small-btn" data-action="nav" data-page="team">Review</button></div>' : "") + "</section>" +
      '<section class="card"><div class="stat">' + openFeedback + '</div><p class="muted">open feedback</p>' +
      '<div class="btn-row"><button class="btn small-btn" data-action="nav" data-page="feedback">Open Feedback</button></div></section>' +
      "</div>" +
      '<section class="card">' +
        switchHtml("real-sending", "Real sending: " + (s.real_sending ? "On" : "Off"),
          "On means approved messages can be sent when a person taps Send. Off blocks every real email to a business. Nothing is ever auto-sent.",
          !!s.real_sending) +
        "<hr style='border-color:var(--border)'>" +
        switchHtml("paused", "Pause everyone",
          "Stops all sending for the whole team (even test emails) until you turn it off.",
          !!s.paused) +
      "</section>" +
      '<section class="card"><h2>Business name and address</h2>' +
      '<form id="business-form">' +
      '<label for="business-name">Business name</label>' +
      '<input id="business-name" name="business_name" value="' + esc(s.business_name || "") + '" required>' +
      '<label for="business-address">Real business address</label>' +
      '<input id="business-address" name="business_address" value="' + esc(s.business_address || "") + '" placeholder="Street, city, country" required>' +
      '<p class="muted small">Required before sending. These go at the end of every email, with the opt-out line.</p>' +
      '<button class="btn" type="submit">Save</button></form></section>' +
      '<section class="card"><h2>Team numbers</h2><div class="grid">' +
      '<div><div class="stat">' + counts.approved + '</div><p class="muted">approved</p></div>' +
      '<div><div class="stat">' + counts.pending + '</div><p class="muted">waiting</p></div>' +
      '<div><div class="stat">' + counts.rejected + '</div><p class="muted">rejected</p></div>' +
      "</div>" +
      '<div class="btn-row"><button class="btn small-btn" data-action="nav" data-page="reports">Open Reports</button></div></section>';
  }


  // ----------------------------------------------------------
  // Businesses (research + approval + sending) and Ideas
  // ----------------------------------------------------------

  function nicheOptions(selected) {
    var groups = (state.ideasData && state.ideasData.niche_groups) || [];
    var html = groups.map(function (g) {
      return '<optgroup label="' + esc(g.group) + '">' +
        g.niches.map(function (n) {
          return '<option value="' + esc(n) + '"' +
            (selected === n ? " selected" : "") + ">" + esc(n) + "</option>";
        }).join("") + "</optgroup>";
    }).join("");
    return html + '<option value="__own__"' +
      (selected === "__own__" ? " selected" : "") +
      ">Your own niche…</option>";
  }

  function runSummaryHtml(run) {
    if (!run) return "";
    var reasons = Object.keys(run.excluded_reasons || {}).map(function (k) {
      return (run.excluded_labels[k] || k) + ": " + run.excluded_reasons[k];
    });
    return '<section class="card"><h2>Last research run</h2>' +
      "<p><strong>" + esc(run.niche) + "</strong> in " + esc(run.city) +
      (run.country ? ", " + esc(run.country) : "") +
      ' <span class="badge">source: ' + esc(run.source) + "</span></p>" +
      '<div class="grid">' +
      '<div><div class="stat">' + run.found_count + '</div><p class="muted">found</p></div>' +
      '<div><div class="stat">' + run.kept_count + '</div><p class="muted">kept</p></div>' +
      '<div><div class="stat">' + run.excluded_count + '</div><p class="muted">left out</p></div>' +
      "</div>" +
      (reasons.length
        ? '<p class="muted">Left out because — ' + esc(reasons.join("; ")) + ".</p>"
        : "") +
      (run.source_counts && Object.keys(run.source_counts).length
        ? '<p class="muted">Found per source — ' + esc(Object.keys(run.source_counts)
            .map(function (k) { return k + ": " + run.source_counts[k]; })
            .join(" · ")) + " (before merging duplicates).</p>"
        : "") +
      ((run.source_notes || []).map(function (note) {
        return '<div class="notice warn" role="status">' + esc(note) + "</div>";
      }).join("")) +
      (run.batch_note ? '<p class="muted">' + esc(run.batch_note) + "</p>" : "") +
      (run.error ? '<p class="muted">' + esc(run.error) + "</p>" : "") +
      "</section>";
  }

  function gmailPickerHtml(id, selectedId) {
    var connected = state.gmails.filter(function (g) { return g.status === "connected"; });
    if (!connected.length) {
      return '<p class="muted">Connect a Gmail first on the Gmail accounts page, then you can send.</p>';
    }
    var options = connected.map(function (g) {
      return '<option value="' + g.id + '"' + (selectedId === g.id ? " selected" : "") + ">" +
        esc(g.email) + " — sent today " + (g.sent_today || 0) + " / " +
        (g.effective_limit || g.daily_limit) +
        (g.warmup_enabled ? " · " + esc(g.warmup_label || "warm-up") : " · no warm-up") +
        "</option>";
    }).join("");
    return '<label for="' + id + '">Send from this Gmail</label>' +
      '<select id="' + id + '">' + options + "</select>";
  }


  var ANGLE_LABELS = {
    observation: "Observation-led", money_leak: "Money-leak",
    helpful: "Helpful-question", shorter: "Shorter", auto: "Auto"
  };

  function noticedHtml(b) {
    var noticed = b.noticed || (b.research_signals && b.research_signals.noticed) || [];
    if (!noticed.length) return "";
    return "<h3>What Resultora noticed</h3><ul>" + noticed.map(function (item) {
      return "<li>" + esc(item) + "</li>";
    }).join("") + "</ul>" +
      '<p class="muted small">Only proven signals are used. “Not found” means not found on the pages checked.</p>';
  }

  function variantPickerHtml(draft) {
    var variants = draft.variants || [];
    if (!variants.length) return "";
    return "<h3>Draft versions</h3>" +
      '<p class="muted small">Resultora scored each version for specific personalisation, curiosity, clarity, an easy reply step, credibility, and spam-trigger wording.</p>' +
      variants.map(function (v, i) {
        var selected = v.subject === draft.subject && v.body === draft.body;
        return '<section class="card" style="margin:10px 0">' +
          "<p>" + (selected ? '<span class="badge green">Chosen</span> ' : "") +
          '<span class="badge">' + esc(v.angle_label || ANGLE_LABELS[v.angle] || v.angle) + "</span> " +
          '<span class="badge">quality ' + (v.score || v.quality_score || 0) + "/100</span></p>" +
          "<p><strong>Subject:</strong> " + esc(v.subject) + "</p>" +
          '<p class="muted small"><strong>Why it may get a reply:</strong> ' +
          esc(v.why || v.quality_notes || "") + "</p>" +
          '<div class="notice" role="status">' +
          esc(v.body).replace(/\n/g, "<br>") + "</div>" +
          (selected ? "" :
            '<div class="btn-row"><button class="btn small-btn secondary" data-action="draft-variant" data-id="' +
            draft.id + '" data-index="' + i + '">Use this version</button></div>') +
          "</section>";
      }).join("");
  }

  function regenerateHtml(draft) {
    var busy = state.busyDraft === draft.id;
    return '<label for="regen-angle-' + draft.id + '">Regenerate angle</label>' +
      '<select id="regen-angle-' + draft.id + '">' +
      '<option value="auto">Auto — 3 angles</option>' +
      '<option value="observation">Observation-led</option>' +
      '<option value="money_leak">Money-leak</option>' +
      '<option value="helpful">Helpful-question</option>' +
      '<option value="shorter">Shorter</option></select>' +
      '<div class="btn-row" style="margin-top:10px">' +
      '<button class="btn small-btn secondary" data-action="draft-regenerate" data-id="' +
      draft.id + '"' + (busy ? " disabled" : "") + ">" +
      (busy ? "Writing stronger versions…" : "Regenerate draft") + "</button></div>" +
      '<p class="muted small">Regenerating makes fresh scored versions from the proven signals. If this draft was approved, it returns to draft for approval again.</p>';
  }


  // ----------------------------------------------------------
  // Send-ready checklist, bulk actions, copy research for AI
  // ----------------------------------------------------------

  function connectedGmails() {
    return state.gmails.filter(function (g) { return g.status === "connected"; });
  }

  function sendBlockers() {
    var st = state.settings || {};
    var blockers = [];
    if (!connectedGmails().length) blockers.push("Connect a Gmail first");
    if (!st.business_name || !st.business_address) {
      blockers.push("Owner must save business name + real business address");
    }
    if (!st.real_sending) blockers.push("Real sending is Off");
    if (st.paused) blockers.push("Paused for everyone");
    return blockers;
  }

  function myDraftsWithEmail() {
    return state.businesses.filter(function (b) {
      return b.draft && b.draft.mine && b.email &&
        b.draft.status !== "rejected" && b.status !== "contacted";
    });
  }

  function myApprovedReady() {
    return state.businesses.filter(function (b) {
      return b.draft && b.draft.mine && b.email &&
        b.draft.status === "approved" && b.status !== "contacted";
    });
  }

  function checklistRow(ok, title, detail, actionHtml) {
    return '<div class="checklist-row"><div style="flex:1">' +
      "<strong>" + (ok ? "✓ " : "✗ ") + esc(title) + "</strong>" +
      '<p class="muted small">' + esc(detail) + "</p></div>" +
      '<span class="badge ' + (ok ? "green" : "red") + '">' +
      (ok ? "Ready" : "Blocked") + "</span>" + (actionHtml || "") + "</div>";
  }

  function sendReadyChecklistHtml() {
    var st = state.settings || {};
    var connected = connectedGmails();
    var hasIdentity = !!(st.business_name && st.business_address);
    var identityAction = "";
    if (!hasIdentity && isOwner()) {
      identityAction =
        '<form id="send-ready-business-form" style="flex-basis:100%">' +
        '<p class="muted small">Google and the law need a real business address ' +
        "in the sign-off of every outreach email. Sending is blocked until you save it here.</p>" +
        '<label for="sr-business-name">Business name</label>' +
        '<input id="sr-business-name" name="business_name" value="' +
          esc(st.business_name || "") + '" placeholder="e.g. Jaslinda Agency" required>' +
        '<label for="sr-business-address">Real business address</label>' +
        '<input id="sr-business-address" name="business_address" value="' +
          esc(st.business_address || "") +
          '" placeholder="Street, city, country" required>' +
        '<div class="btn-row"><button class="btn small-btn" type="submit">' +
        "Save business name and address</button></div></form>";
    } else if (!hasIdentity) {
      identityAction = '<p class="muted small" style="flex-basis:100%">' +
        "Ask the owner to save the business name and real business address. " +
        "Sending is blocked until then.</p>";
    }
    var realAction = !st.real_sending && isOwner()
      ? '<button class="btn small-btn secondary" data-action="enable-real-sending">Turn Real sending On</button>'
      : !st.real_sending
        ? '<span class="muted small">Ask the owner</span>' : "";
    var pauseAction = st.paused && isOwner()
      ? '<button class="btn small-btn secondary" data-action="lift-pause">Lift pause</button>'
      : st.paused ? '<span class="muted small">Ask the owner</span>' : "";
    var blockers = sendBlockers();
    return '<section class="card"><h2>Send-ready checklist</h2>' +
      (blockers.length
        ? '<div class="notice warn" role="status"><strong>Sending is blocked:</strong> ' +
          esc(blockers.join(" · ")) + ". Fix the ✗ items below.</div>"
        : '<div class="notice good" role="status"><strong>All ready.</strong> ' +
          "Approve a draft, choose your Gmail, and send.</div>") +
      checklistRow(connected.length > 0, "Gmail connected",
        connected.length
          ? connected.map(function (g) { return g.email; }).join(", ")
          : "No Gmail connected yet. Connect one to send.",
        connected.length ? ""
          : '<button class="btn small-btn secondary" data-action="nav" data-page="gmails">Connect a Gmail</button>') +
      checklistRow(hasIdentity, "Business name and real address saved",
        hasIdentity
          ? st.business_name + " — " + st.business_address
          : "Missing. It goes at the end of every email, so sending is blocked.",
        identityAction) +
      checklistRow(!!st.real_sending, "Real sending On",
        st.real_sending
          ? "Approved messages can be sent when a person taps Send."
          : "Off blocks every real email to a business.",
        realAction) +
      checklistRow(!st.paused, "Not paused",
        st.paused
          ? "Pause everyone is on. All sending is stopped."
          : "Pause everyone is off.",
        pauseAction) +
      "</section>";
  }

  function bulkActionsHtml() {
    var withEmail = myDraftsWithEmail().length;
    var approved = myApprovedReady().length;
    var busy = state.busyBulk;
    return '<section class="card"><h2>Do it for all</h2>' +
      '<p class="muted">Your drafts with an email: <strong>' + withEmail +
      "</strong> · approved and ready: <strong>" + approved + "</strong></p>" +
      gmailPickerHtml("bulk-gmail") +
      '<div class="btn-row" style="margin-top:12px">' +
      '<button class="btn small-btn secondary" data-action="copy-all-research"' +
        (state.businesses.length ? "" : " disabled") + ">Copy all research</button>" +
      '<button class="btn small-btn" data-action="approve-all"' +
        (withEmail && !busy ? "" : " disabled") + ">" +
        (busy === "approve-all" ? "Approving…" :
          "Tick all 3 checks + Approve all drafts with email") + "</button>" +
      '<button class="btn small-btn" data-action="send-all-approved"' +
        (approved && connectedGmails().length && !busy ? "" : " disabled") + ">" +
        (busy === "send-all" ? "Sending one by one…" : "Send all approved") +
        "</button></div>" +
      '<p class="muted small">These are YOUR drafts — every member approves and sends ' +
      "their own messages themselves. Copy all research gives the research to another AI. " +
      "Approve all ticks still open / independent / right person for your drafts with an email. " +
      "Send all approved sends them one by one from the Gmail above, respecting limits, pause and the stop list. " +
      "Nothing sends without your confirm.</p>" +
      (!withEmail ? '<p class="muted small">Approve all is off because you have no drafts with an email yet.</p>' : "") +
      (!approved ? '<p class="muted small">Send all approved is off because no draft is approved and ready yet.</p>' : "") +
      (!connectedGmails().length ? '<p class="muted small">Connect a Gmail before sending.</p>' : "") +
      "</section>";
  }

  var EXTERNAL_AI_PROMPT =
    "You are an expert cold outreach writer. Using ONLY the proven research below, " +
    "write a solid, personalised first cold outreach email for this business. " +
    "Rules: very simple English; short and warm; open with one specific observation " +
    "from the research; name one proven problem (or, if label is General, only ask " +
    "one question and claim nothing); say what it may cost them using the word may; " +
    "end with ONE easy question; no invented facts, clients, reviews, results or " +
    "promises; no price; no list of services; no links; no false praise. " +
    "Return exactly this format:\nSubject: <short personalised subject>\n\n<email body>";

  function researchTextForBusiness(b, includePrompt) {
    var noticed = b.noticed ||
      (b.research_signals && b.research_signals.noticed) || [];
    var lines = [];
    if (includePrompt) lines.push(EXTERNAL_AI_PROMPT, "", "--- RESEARCH ---");
    lines.push(
      "Business: " + b.name,
      "Niche: " + b.niche,
      "City: " + [b.city, b.country].filter(Boolean).join(", "),
      "Address: " + (b.address || "not listed"),
      "Website: " + (b.website || "none listed"),
      "Email: " + (b.email || "none found (never guess an email)"),
      "Phone: " + (b.phone || "not listed"),
      "Source: " + ((b.sources && b.sources.length ? b.sources : [b.source]).join(" + ")),
      "Label: " + b.label,
      "Proven problem: " + (b.problem_title || "none proven"),
      "Proof: " + (b.problem_proof || ""),
      "Proof page: " + (b.proof_page || "—") +
        " · checked " + (b.checked_at || "").slice(0, 10),
      "Score: " + b.score + " — " + (b.score_reasons || []).join(" "),
      "Identity confidence: " + b.confidence +
        (b.check_first ? " · CHECK FIRST: " + (b.check_first_reason || "") : "")
    );
    if (noticed.length) {
      lines.push("What Resultora noticed:");
      noticed.forEach(function (n) { lines.push("- " + n); });
    }
    if (b.detail) {
      var det = b.detail;
      lines.push("", "Full details & pitch:");
      if (det.about && det.about.opening_hours) {
        lines.push("Opening hours: " + det.about.opening_hours);
      }
      lines.push("What they HAVE (proven):");
      (det.have || []).forEach(function (n) { lines.push("- " + n); });
      lines.push("What they DON'T have (not found on pages checked):");
      (det.missing || []).forEach(function (n) { lines.push("- " + n); });
      if (det.pitch) {
        lines.push("Pitch this:",
          "- Service/idea: " + (det.pitch.service || "") +
            (det.pitch.idea_title ? " — " + det.pitch.idea_title : ""),
          "- Why it may earn them more: " + (det.pitch.why || ""),
          "- First question: " + (det.pitch.first_question || ""),
          "- Free offer: " + (det.pitch.free_offer || ""));
      }
    }
    if (b.website_title) lines.push("Website title: " + b.website_title);
    if (b.website_description) lines.push("Website description: " + b.website_description);
    if (b.draft && b.draft.mine && b.draft.body) {
      lines.push("", "Current Resultora draft (improve it or write a better one):",
        "Subject: " + b.draft.subject, "", b.draft.body);
    }
    return lines.join("\n");
  }

  function allResearchText() {
    var sorted = state.businesses.slice().sort(function (a, b) {
      return (b.email ? 1 : 0) - (a.email ? 1 : 0) || b.score - a.score;
    }).slice(0, 50);
    var text = EXTERNAL_AI_PROMPT +
      "\n\nWrite one email per business below. For each, start with " +
      "the business name, then Subject: line, then the body. " +
      "Separate each business clearly.\n";
    sorted.forEach(function (b, i) {
      text += "\n\n===== BUSINESS " + (i + 1) + " OF " + sorted.length +
        ": " + b.name + " =====\n" + researchTextForBusiness(b, false);
    });
    if (text.length > 60000) {
      text = text.slice(0, 60000) +
        "\n\n[Copied research was capped at 60,000 characters. Copy single businesses for the rest.]";
    }
    return text;
  }

  function copyTextToClipboard(text, successMessage) {
    var done = function () { setMessage("good", successMessage); render(); };
    var fallback = function () {
      var ta = document.createElement("textarea");
      ta.value = text;
      ta.style.position = "fixed"; ta.style.opacity = "0";
      document.body.appendChild(ta);
      ta.select();
      try { document.execCommand("copy"); done(); }
      catch (e) {
        setMessage("error", "Copy did not work in this browser. Select the text and copy it by hand.");
        render();
      }
      document.body.removeChild(ta);
    };
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(done, fallback);
    } else {
      fallback();
    }
  }

  function draftStepsHtml(b, draft) {
    var ticksDone = draft.still_open && draft.independent && draft.right_person;
    var current = b.status === "contacted" ? 5
      : !ticksDone ? 1
      : draft.status !== "approved" ? 2
      : !connectedGmails().length ? 3 : 4;
    var steps = ["1 Check ticks", "2 Approve", "3 Choose Gmail", "4 Send"];
    return '<div class="draft-steps">' + steps.map(function (label, i) {
      var n = i + 1;
      var cls = n < current ? "done" : n === current ? "current" : "";
      return '<span class="draft-step ' + cls + '">' +
        (n < current ? "✓ " : "") + label + "</span>";
    }).join("") + "</div>";
  }

  function pasteHtml(draft) {
    return '<h3>Paste message from another AI</h3>' +
      '<p class="muted small">Copy the research above, give it to another AI, ' +
      "then paste its message here. Resultora auto-fills the subject and message, " +
      "adds the sign-off and opt-out if missing, and puts it back to draft for your approval.</p>" +
      '<label for="paste-' + draft.id + '">Paste the AI message</label>' +
      '<textarea id="paste-' + draft.id + '" rows="7" ' +
      'placeholder="Subject: ...&#10;&#10;Hello ... team, ..."></textarea>' +
      '<div class="btn-row"><button class="btn small-btn secondary" ' +
      'data-action="draft-paste" data-id="' + draft.id +
      '">Auto-fill draft</button></div>';
  }


  function detailListHtml(title, items) {
    if (!items || !items.length) {
      return "<h4>" + esc(title) + '</h4><p class="muted small">Nothing proven here yet.</p>';
    }
    return "<h4>" + esc(title) + "</h4><ul>" + items.map(function (item) {
      return "<li>" + esc(item) + "</li>";
    }).join("") + "</ul>";
  }

  // Expandable full details & pitch: about / have / don't have /
  // pitch this / proof. Server builds it from proven signals only.
  function detailPanelHtml(b) {
    var d = b.detail;
    if (!d) return "";
    var a = d.about || {}, pitch = d.pitch || {}, proof = d.proof || {};
    var aboutRows = [
      ["Niche", a.niche],
      ["City", [a.city, a.country].filter(Boolean).join(", ")],
      ["Address", a.address || "not listed"],
      ["Website", a.website || "none listed"],
      ["Email", a.email || "none found (never guess an email)"],
      ["Phone", a.phone || "not listed"],
      ["Opening hours", a.opening_hours || "not found on pages checked"],
      ["Source", a.source],
      ["Checked", (a.checked_at || "").slice(0, 10)],
      ["Identity confidence", a.confidence +
        (a.check_first ? " · CHECK FIRST: " + (a.check_first_reason || "") : "")],
    ].filter(function (row) { return row[1]; });
    return '<details class="detail-panel"><summary><strong>Full details &amp; pitch</strong> — ' +
      "what they have, what they don't have, and what you can pitch</summary>" +
      "<h4>About</h4><ul>" + aboutRows.map(function (row) {
        return "<li><strong>" + esc(row[0]) + ":</strong> " + esc(row[1]) + "</li>";
      }).join("") + "</ul>" +
      (a.website_description
        ? '<p class="muted small">Website says: ' + esc(a.website_description) + "</p>" : "") +
      detailListHtml("What they HAVE (proven)", d.have) +
      detailListHtml("What they DON'T have (not found on pages checked)", d.missing) +
      "<h4>Pitch this</h4><ul>" +
      "<li><strong>Service/idea:</strong> " + esc(pitch.service || "") +
        (pitch.idea_title ? " — " + esc(pitch.idea_title) : "") + "</li>" +
      "<li><strong>Why it may earn them more:</strong> " + esc(pitch.why || "") + "</li>" +
      "<li><strong>What the owner cares about:</strong> " + esc(pitch.owner_cares || "") + "</li>" +
      "<li><strong>First question:</strong> " + esc(pitch.first_question || "") + "</li>" +
      "<li><strong>Free offer:</strong> " + esc(pitch.free_offer || "") + "</li></ul>" +
      "<h4>Proof</h4><ul>" +
      "<li><strong>Label:</strong> " + esc(proof.label || b.label) + "</li>" +
      "<li><strong>Problem:</strong> " + esc(proof.problem_title || b.problem_title) + "</li>" +
      "<li>" + esc(proof.problem_proof || b.problem_proof) + "</li>" +
      (proof.proof_page
        ? "<li><strong>Proof page:</strong> " + esc(proof.proof_page) + "</li>" : "") +
      "<li><strong>Checked:</strong> " + esc((proof.checked_at || b.checked_at || "").slice(0, 10)) + "</li>" +
      "<li><strong>Score " + (proof.score != null ? proof.score : b.score) + ":</strong> " +
        esc((proof.score_reasons || b.score_reasons || []).join(" ")) + "</li></ul>" +
      '<p class="muted small">“Not found” means not found on the pages checked — ' +
      "never claim it exists nowhere.</p></details>";
  }

  function businessCard(b) {
    var labelBadge = b.label === "True detail"
      ? '<span class="badge green">True detail</span>'
      : '<span class="badge amber">General</span>';
    var draft = b.draft;
    var draftHtml = "";
    if (draft && draft.mine) {
      var statusBadge = b.status === "contacted"
        ? '<span class="badge green">Sent — follow-ups set for 3, 7 and 14 days</span>'
        : draft.status === "approved"
        ? '<span class="badge green">Approved — ready to send</span>'
        : draft.status === "rejected"
          ? '<span class="badge red">Rejected</span>'
          : '<span class="badge">Draft — needs your approval</span>';
      draftHtml =
        '<hr style="border-color:var(--border)">' +
        "<h3>Your draft message</h3>" + draftStepsHtml(b, draft) + "<p>" + statusBadge +
        (draft.quality_score
          ? ' <span class="badge">quality ' + draft.quality_score + "/100</span>" +
            ' <span class="badge">' + esc(draft.angle_label || ANGLE_LABELS[draft.angle] || draft.angle) + "</span>"
          : "") + "</p>" +
        (draft.quality_notes
          ? '<p class="muted small"><strong>Why this may get a reply:</strong> ' +
            esc(draft.quality_notes) + "</p>" : "") +
        variantPickerHtml(draft) +
        (draft.status !== "rejected" && b.status !== "contacted"
          ? regenerateHtml(draft) + pasteHtml(draft) : "") +
        '<label for="subject-' + draft.id + '">Subject</label>' +
        '<input id="subject-' + draft.id + '" value="' + esc(draft.subject) + '">' +
        '<label for="body-' + draft.id + '">Message (you can edit it)</label>' +
        '<textarea id="body-' + draft.id + '" rows="10">' + esc(draft.body) + "</textarea>" +
        '<p class="muted small">Before approving, tick all three:</p>' +
        '<label class="check-row"><input type="checkbox" id="open-' + draft.id + '"' +
          (draft.still_open ? " checked" : "") + "> Still open</label>" +
        '<label class="check-row"><input type="checkbox" id="ind-' + draft.id + '"' +
          (draft.independent ? " checked" : "") + "> Independent (not a big chain)</label>" +
        '<label class="check-row"><input type="checkbox" id="right-' + draft.id + '"' +
          (draft.right_person ? " checked" : "") + "> Right person</label>" +
        '<div class="btn-row" style="margin-top:12px">' +
        '<button class="btn small-btn secondary" data-action="draft-save" data-id="' + draft.id + '">Save draft</button>' +
        '<button class="btn small-btn" data-action="draft-approve" data-id="' + draft.id + '">Approve</button>' +
        '<button class="btn small-btn danger" data-action="draft-reject" data-id="' + draft.id + '">Reject</button>' +
        "</div>" +
        (draft.idea_test ? '<p><span class="badge amber">Newer-idea test (about 1 in 5)</span></p>' : "") +
        (b.status === "contacted"
          ? '<p class="muted">Sent. Follow-ups are set for 3, 7 and 14 days — each needs your approval on the Replies page.</p>'
          : !b.email
            ? '<p class="muted">No public email was found, so this cannot be sent. We never guess an email. ' +
              "You can still copy the research for another AI.</p>"
            : gmailPickerHtml("send-gmail-" + draft.id) +
              '<div class="btn-row" style="margin-top:10px">' +
              '<button class="btn" data-action="draft-approve-send" data-id="' + draft.id +
              '" data-business="' + esc(b.name) + '" data-email="' + esc(b.email) + '"' +
              (connectedGmails().length ? "" : " disabled") + ">Approve &amp; send</button>" +
              (draft.status === "approved"
                ? '<button class="btn secondary" data-action="draft-send" data-id="' + draft.id +
                  '" data-business="' + esc(b.name) + '" data-email="' + esc(b.email) + '"' +
                  (connectedGmails().length ? "" : " disabled") + ">Send this email</button>"
                : "") +
              "</div>" +
              (connectedGmails().length ? ""
                : '<p class="muted small">Approve &amp; send is off until you connect a Gmail.</p>') +
              (sendBlockers().length
                ? '<p class="muted small"><strong>Before sending:</strong> ' +
                  esc(sendBlockers().join(" · ")) +
                  ". See the Send-ready checklist at the top of this page.</p>"
                : "") +
              '<p class="muted small">Approve &amp; send ticks approval and sends in one go after you confirm ' +
              "the exact From, To, subject and message. Daily and warm-up limits are checked on the server.</p>");
    } else if (b.contacted || b.status === "contacted") {
      draftHtml = '<hr style="border-color:var(--border)">' +
        '<p><span class="badge green">Another member already contacted</span></p>' +
        '<p class="muted">This business has already been emailed by the team' +
        (b.contacted_by_name ? " (" + esc(b.contacted_by_name) + ")" : "") +
        ", so nobody can email it again. Follow-ups belong to the sender.</p>";
    } else {
      var others = (b.other_drafts || []).map(function (o) {
        return (o.owner_name || "a team member") + " (" + o.status + ")";
      });
      draftHtml = '<hr style="border-color:var(--border)">' +
        "<h3>Your message</h3>" +
        '<p class="muted">You do not have your own draft for this business yet. ' +
        "Make one from the research above, then approve and send it yourself " +
        "from your Gmail — the owner does not need to approve your message.</p>" +
        (others.length
          ? '<p class="muted small">Also working on it: ' + esc(others.join(", ")) +
            ". Their draft does not block yours; whoever sends first contacts the business, " +
            "and then nobody else can email it.</p>"
          : "") +
        '<div class="btn-row"><button class="btn" data-action="make-my-message" data-id="' +
        b.id + '"' + (state.busyDraft === b.id ? " disabled" : "") + ">" +
        (state.busyDraft === b.id ? "Crafting your message…" : "Make my message") +
        "</button></div>";
    }

    return '<section class="card">' +
      "<h2>" + esc(b.name) + "</h2>" +
      "<p>" + labelBadge +
      ' <span class="badge">score ' + b.score + "</span>" +
      (b.check_first ? ' <span class="badge red">Check first</span>' : "") +
      ' <span class="badge">' + esc(b.niche) + "</span>" +
      (b.sources && b.sources.length ? b.sources : [b.source])
        .map(function (src) {
          return ' <span class="badge">source: ' + esc(src) + "</span>";
        }).join("") + "</p>" +
      '<p class="muted">' + esc([b.address, b.city, b.country].filter(Boolean).join(", ")) +
      (b.phone ? " · " + esc(b.phone) : "") + "</p>" +
      (b.website
        ? '<p>Website: <a href="' + esc(b.website) + '" target="_blank" rel="noopener noreferrer">' +
          esc(b.website) + "</a></p>"
        : '<p class="muted">No website listed.</p>') +
      (b.email
        ? "<p>Email: <strong>" + esc(b.email) + "</strong><br>" +
          '<span class="muted small">' + esc(b.email_source) +
          (b.email_proof_page ? " — " + esc(b.email_proof_page) : "") +
          (b.email_proof_snippet ? '<br>“' + esc(b.email_proof_snippet) + '”' : "") +
          "</span></p>"
        : '<p class="muted">No public email found yet. We never guess an email.</p>') +
      noticedHtml(b) + detailPanelHtml(b) +
      "<h3>" + esc(b.problem_title) + "</h3>" +
      "<p>" + esc(b.problem_proof) + "</p>" +
      (b.proof_page
        ? '<p class="muted small">Proof page: ' + esc(b.proof_page) +
          " · checked " + esc(gmailDate(b.checked_at)) + "</p>"
        : '<p class="muted small">Checked ' + esc(gmailDate(b.checked_at)) + "</p>") +
      (b.check_first && b.check_first_reason
        ? '<p class="muted"><strong>Check first:</strong> ' + esc(b.check_first_reason) + "</p>"
        : "") +
      '<p class="muted small">Why this score: ' + esc((b.score_reasons || []).join(" ")) + "</p>" +
      '<p class="muted small">Identity confidence: ' + esc(b.confidence) +
      (b.creator_name ? " · found by " + esc(b.creator_name) : "") + "</p>" +
      '<div class="btn-row"><button class="btn small-btn secondary" ' +
      'data-action="copy-research" data-id="' + b.id +
      '">Copy research for AI</button></div>' +
      '<p class="muted small">Copies this business research plus a ready prompt. ' +
      "Give it to another AI, then paste its message back into the draft below.</p>" +
      draftHtml +
      "</section>";
  }

  function pageBusinesses() {
    var f = state.researchForm;
    var counts = [5, 10, 20, 50, 100, 500, 1000].map(function (n) {
      return '<option value="' + n + '"' + (f.count === n ? " selected" : "") +
        ">" + n.toLocaleString("en-GB") + " businesses</option>";
    }).join("");
    var needs = [
      ["any", "Any need"],
      ["no_website", "No website"],
      ["not_phone_friendly", "Website not phone-friendly"],
      ["outdated", "Outdated website"],
      ["no_social", "No social media links"],
    ].map(function (pair) {
      return '<option value="' + pair[0] + '"' +
        (f.need === pair[0] ? " selected" : "") + ">" + pair[1] + "</option>";
    }).join("");

    var sorted = state.businesses.slice().sort(function (a, b) {
      var rank = function (x) {
        return x.label === "True detail" ? 0 : 1;
      };
      return rank(a) - rank(b) || b.score - a.score;
    });

    return "<h1>Businesses</h1>" + sendReadyChecklistHtml() +
      '<p class="muted">Pick a niche and a city. Resultora finds real businesses, ' +
      "checks each one's own website, proves one real problem where it can, and writes " +
      "a unique draft for your approval. Nothing is sent until you approve it, choose your Gmail, and tap Send.</p>" +
      '<div class="notice warn" role="status"><strong>Where businesses come from:</strong> ' +
      "free open data and official registers you tick below. We never copy lists from " +
      "Google Maps, Yelp, LinkedIn or Facebook, and we never guess an email.</div>" +
      '<section class="card"><h2>Start research</h2>' +
      '<form id="research-form">' +
      '<label for="research-niche">Niche</label>' +
      '<select id="research-niche" name="niche">' + nicheOptions(f.niche) + "</select>" +
      '<label for="research-own">Your own niche (only if you picked “Your own niche”)</label>' +
      '<input id="research-own" name="own_niche" value="' + esc(f.own_niche) +
        '" placeholder="e.g. wedding cake makers">' +
      '<label for="research-city">City</label>' +
      '<input id="research-city" name="city" value="' + esc(f.city) +
        '" placeholder="e.g. Leeds" required>' +
      '<label for="research-country">Country</label>' +
      '<input id="research-country" name="country" value="' + esc(f.country) +
        '" placeholder="e.g. United Kingdom">' +
      '<label for="research-count">How many businesses?</label>' +
      '<select id="research-count" name="count">' + counts + "</select>" +
      '<p class="muted small">One run researches up to 50 businesses. ' +
      "Larger counts run in batches of 50 — run research again for the next batch.</p>" +
      '<label for="research-need">Need to look for</label>' +
      '<select id="research-need" name="need">' + needs + "</select>" +
      "<fieldset><legend>Research sources</legend>" +
      '<label class="check-row"><input type="checkbox" name="source_overture"' +
        (f.sources.indexOf("overture") >= 0 ? " checked" : "") +
        "> <strong>Overture Maps</strong></label>" +
      '<p class="muted small">Open list of places with websites, phones and some emails. ' +
      "Prepared city by city — if your city is not ready yet, Resultora queues it and " +
      "shows the other sources now. It never fakes Overture results.</p>" +
      '<label class="check-row"><input type="checkbox" name="source_openstreetmap"' +
        (f.sources.indexOf("openstreetmap") >= 0 ? " checked" : "") +
        "> <strong>OpenStreetMap</strong></label>" +
      '<p class="muted small">Open map data. Connected and live now.</p>' +
      '<label class="check-row"><input type="checkbox" name="source_registers"' +
        (f.sources.indexOf("registers") >= 0 ? " checked" : "") +
        "> <strong>Official registers</strong></label>" +
      '<p class="muted small">Public lists such as food hygiene ratings. Connected: ' +
      "UK Food Standards Agency for food niches in the UK. More registers coming.</p>" +
      "</fieldset>" +
      '<button class="btn" type="submit" ' + (state.busyResearch ? "disabled" : "") + ">" +
      (state.busyResearch
        ? "Researching… checking each website, please wait"
        : "Start research") + "</button>" +
      "</form></section>" +
      runSummaryHtml(state.runs[0]) + bulkActionsHtml() +
      "<h2>Businesses found (" + sorted.length + ")</h2>" +
      (sorted.length
        ? sorted.map(businessCard).join("")
        : '<section class="card"><p class="muted">No businesses yet. ' +
          "Start research above and they will appear here with a draft message each.</p></section>");
  }

  function pageIdeas() {
    var data = state.ideasData || { ideas: [], niche_count: 53 };
    var cards = data.ideas.map(function (idea) {
      var canEdit = isOwner() || idea.created_by === state.profile.id;
      return '<section class="card">' +
        "<h2>" + esc(idea.title) + "</h2>" +
        '<p><span class="badge amber">' + esc(idea.status) + '</span> ' +
        '<span class="badge">' +
        (idea.niches === "booking" ? "Niches where booking matters"
          : idea.niches === "all" ? "All " + data.niche_count + " niches"
          : esc(idea.niches)) + "</span> " +
        (idea.active ? '<span class="badge green">on</span>' : '<span class="badge red">off</span>') +
        (idea.is_custom ? ' <span class="badge">team idea</span>' : "") + "</p>" +
        "<p><strong>Sign to look for:</strong> " + esc(idea.sign) + "</p>" +
        "<p><strong>What it may cost them:</strong> " + esc(idea.cost) + "</p>" +
        "<p><strong>Service that helps:</strong> " + esc(idea.service) + "</p>" +
        "<p><strong>One first question:</strong> " + esc(idea.question) + "</p>" +
        (canEdit
          ? '<form class="idea-edit-form" data-id="' + idea.id + '">' +
            '<label>Title<input name="title" value="' + esc(idea.title) + '" required></label>' +
            '<label>Sign to look for<input name="sign" value="' + esc(idea.sign) + '"></label>' +
            '<label>What it may cost them<input name="cost" value="' + esc(idea.cost) + '"></label>' +
            '<label>Service that helps<input name="service" value="' + esc(idea.service) + '"></label>' +
            '<label>One first question<input name="question" value="' + esc(idea.question) + '"></label>' +
            '<div class="btn-row"><button class="btn small-btn" type="submit">Save idea</button>' +
            '<button class="btn small-btn secondary" type="button" data-action="idea-toggle" data-id="' + idea.id +
            '" data-active="' + (idea.active ? "0" : "1") + '">' +
            (idea.active ? "Switch off" : "Switch on") + "</button></div></form>"
          : "") +
        "</section>";
    }).join("");
    return "<h1>Ideas library</h1>" +
      '<p class="muted">One idea per business. A proven problem (“True detail”) always ' +
      "comes before a general question. Ideas are <strong>Still testing</strong> until " +
      "about 300 real emails show which ideas get interested replies; after that, " +
      "ideas with more interested replies score higher. About 1 business in 5 gets a " +
      "newer-idea test draft.</p>" +
      '<section class="card"><h2>Add a team idea</h2>' +
      '<form id="idea-form">' +
      '<label for="idea-title">Title</label><input id="idea-title" name="title" required placeholder="e.g. No online menu">' +
      '<label for="idea-sign">Sign to look for</label><input id="idea-sign" name="sign">' +
      '<label for="idea-cost">What it may cost them</label><input id="idea-cost" name="cost">' +
      '<label for="idea-service">Service that helps</label><input id="idea-service" name="service">' +
      '<label for="idea-question">One first question</label><input id="idea-question" name="question">' +
      '<button class="btn" type="submit">Add idea</button></form></section>' + cards;
  }

  var INTENT_LABELS = {
    interested: "Interested", question: "Asks a question", price: "Asks price",
    free_check: "Asks if free", robot: "Asks if robot", where: "Asks where we are",
    real: "Asks if real", not_now: "Not now", wrong_person: "Wrong person",
    already_has_someone: "Already has someone", wants_call: "Wants a call",
    no_calls: "No calls", stop: "Stop / clear no",
    angry_legal_sad: "Angry, legal or sad — person needed",
    auto_reply: "Automatic reply", unsure: "Unsure — person needed",
  };

  function pageReplies() {
    var followCards = state.followUps.map(function (f) {
      var due = f.status === "due" || f.status === "approved";
      return '<section class="card"><h3>Follow-up after ' + f.stage + " days — " +
        esc(f.business_name) + "</h3>" +
        '<p><span class="badge' + (due ? " amber" : "") + '">' + esc(f.status) + "</span> " +
        '<span class="badge">due ' + esc(gmailDate(f.due_at)) + "</span> " +
        '<span class="badge">' + esc(f.niche || "") + "</span></p>" +
        '<p class="muted">To: ' + esc(f.business_email) + "</p>" +
        (due
          ? '<label for="fu-subject-' + f.id + '">Subject</label>' +
            '<input id="fu-subject-' + f.id + '" value="' + esc(f.subject) + '">' +
            '<label for="fu-body-' + f.id + '">Message (you can edit it)</label>' +
            '<textarea id="fu-body-' + f.id + '" rows="8">' + esc(f.body) + "</textarea>" +
            '<div class="btn-row">' +
            '<button class="btn small-btn secondary" data-action="followup-save" data-id="' + f.id + '">Save</button>' +
            '<button class="btn small-btn" data-action="followup-approve" data-id="' + f.id + '">Approve</button>' +
            '<button class="btn small-btn danger" data-action="followup-reject" data-id="' + f.id + '">Reject</button></div>' +
            (f.status === "approved"
              ? gmailPickerHtml("fu-gmail-" + f.id, f.gmail_account_id) +
                '<div class="btn-row"><button class="btn" data-action="followup-send" data-id="' + f.id +
                '" data-business="' + esc(f.business_name) + '" data-email="' + esc(f.business_email) +
                '">Send follow-up</button></div>'
              : '<p class="muted small">Approve first, then choose your Gmail and tap Send. Nothing is auto-sent.</p>')
          : '<p class="muted">This follow-up draft will be prepared when it is due. ' +
            "Any real reply or stop cancels it.</p>") +
        "</section>";
    }).join("");
    var replyCards = state.replies.map(function (r) {
      var canAnswer = ["new", "approved", "needs_person"].indexOf(r.status) !== -1;
      return '<section class="card"><h3>' + esc(r.business_name) + "</h3>" +
        '<p><span class="badge' + (r.intent === "interested" ? " green" : r.needs_person ? " red" : " amber") + '">' +
        esc(INTENT_LABELS[r.intent] || r.intent) + '</span> ' +
        '<span class="badge">' + esc(r.status.replace(/_/g, " ")) + "</span> " +
        '<span class="badge">' + esc(r.niche || "") + "</span></p>" +
        '<p class="muted">From ' + esc(r.from_email) + " · " + esc(gmailDate(r.received_at)) + "</p>" +
        '<div class="notice" role="status"><strong>Their reply:</strong><br>' +
        esc(r.body).replace(/\n/g, "<br>") + "</div>" +
        (r.intent === "stop"
          ? '<p class="muted"><strong>No answer will be sent.</strong> This business is now blocked for the whole team, for good.</p>'
          : r.intent === "auto_reply"
            ? '<p class="muted">Automatic reply. Resultora waits — no answer is sent.</p>'
            : canAnswer
              ? (r.needs_person
                  ? '<p class="muted"><strong>A person must write this answer.</strong> The AI wrote nothing. ' +
                    "Write your answer below, save, approve, then send.</p>" : "") +
                '<label for="reply-subject-' + r.id + '">Subject</label>' +
                '<input id="reply-subject-' + r.id + '" value="' + esc(r.draft_subject) + '">' +
                '<label for="reply-body-' + r.id + '">Your answer (you can edit it)</label>' +
                '<textarea id="reply-body-' + r.id + '" rows="8">' + esc(r.draft_body) + "</textarea>" +
                '<div class="btn-row">' +
                '<button class="btn small-btn secondary" data-action="reply-save" data-id="' + r.id + '">Save answer</button>' +
                '<button class="btn small-btn" data-action="reply-approve" data-id="' + r.id + '">Approve</button>' +
                '<button class="btn small-btn danger" data-action="reply-reject" data-id="' + r.id + '">Reject</button></div>' +
                (r.status === "approved"
                  ? gmailPickerHtml("reply-gmail-" + r.id, r.gmail_account_id) +
                    '<div class="btn-row"><button class="btn" data-action="reply-send" data-id="' + r.id +
                    '" data-business="' + esc(r.business_name) + '" data-email="' + esc(r.from_email) +
                    '">Send answer</button></div>'
                  : '<p class="muted small">Approve first, then send. Nothing is auto-sent.</p>')
              : '<p class="muted">Status: ' + esc(r.status) + ".</p>") +
        "</section>";
    }).join("");
    var replyReading = state.gmails.some(function (g) { return g.reply_reading; });
    return "<h1>Replies</h1>" +
      '<p class="muted">Replies to emails Resultora sent. The AI drafts an answer; ' +
      "you approve, edit or reject it before anything is sent back. " +
      "Checking happens every 5 minutes for Gmails with reply reading on, or tap Check now.</p>" +
      (replyReading ? "" :
        '<div class="notice warn" role="status">No Gmail has reply reading on yet. ' +
        "Normal connect is send-only. Go to <strong>Gmail accounts</strong> and tap " +
        "<strong>Enable reply reading</strong> for one Gmail if you want replies to appear here.</div>") +
      '<div class="btn-row"><button class="btn" data-action="check-replies">Check now</button></div>' +
      "<h2>Replies (" + state.replies.length + ")</h2>" +
      (replyCards || '<section class="card"><p class="muted">No replies yet.</p></section>') +
      "<h2>Follow-ups (" + state.followUps.length + ")</h2>" +
      '<p class="muted">Due after 3, 7 and 14 days. Any real reply or stop cancels them. ' +
      "Each follow-up needs your approval before sending.</p>" +
      (followCards || '<section class="card"><p class="muted">No follow-ups waiting.</p></section>');
  }

  function pageReports() {
    var r = state.reports || { totals: {}, mine: {}, members: [], niches: [], ideas: [], intents: [] };
    var t = r.totals || {};
    function stat(n, label) {
      return '<section class="card"><div class="stat">' + (n || 0) +
        '</div><p class="muted">' + label + "</p></section>";
    }
    function table(headers, rows) {
      return '<div style="overflow-x:auto"><table class="report-table"><thead><tr>' +
        headers.map(function (h) { return "<th>" + esc(h) + "</th>"; }).join("") +
        "</tr></thead><tbody>" + rows + "</tbody></table></div>";
    }
    var memberRows = (r.members || []).map(function (m) {
      return "<tr><td>" + esc(m.name) + "</td><td>" + m.researched + "</td><td>" +
        m.approved + "</td><td>" + m.sent + "</td><td>" + m.replies +
        "</td><td>" + m.interested + "</td></tr>";
    }).join("");
    var nicheRows = (r.niches || []).map(function (n) {
      return "<tr><td>" + esc(n.niche) + "</td><td>" + n.researched + "</td><td>" +
        n.sent + "</td><td>" + n.replies + "</td><td>" + n.interested + "</td></tr>";
    }).join("");
    var ideaRows = (r.ideas || []).map(function (i) {
      return "<tr><td>" + esc(i.title) + "</td><td>" + esc(i.status) + "</td><td>" +
        i.sent + "</td><td>" + i.interested + "</td><td>" +
        (i.score_boost ? "+" + i.score_boost : "—") + "</td></tr>";
    }).join("");
    var intentRows = (r.intents || []).map(function (i) {
      return "<tr><td>" + esc(INTENT_LABELS[i.intent] || i.intent) +
        "</td><td>" + i.n + "</td></tr>";
    }).join("");
    return "<h1>Reports</h1>" +
      '<p class="muted">' + esc(r.testing_note || "") +
      " Counts only — nobody sees another member's Gmails here.</p>" +
      '<div class="grid">' +
        stat(t.researched, "researched") + stat(t.true_detail, "True detail") +
        stat(t.general, "General") + stat(t.drafts_approved, "drafts approved") +
        stat(t.sent, "emails sent") + stat(t.followups_due, "follow-ups due") +
        stat(t.followups_sent, "follow-ups sent") + stat(t.replies, "replies") +
        stat(t.interested, "interested") + stat(t.stops, "stop-list entries") +
      "</div>" +
      '<section class="card"><h2>By team member</h2>' +
      (memberRows ? table(["Person", "Researched", "Approved", "Sent", "Replies", "Interested"], memberRows)
                  : '<p class="muted">No numbers yet.</p>') + "</section>" +
      '<section class="card"><h2>By niche</h2>' +
      (nicheRows ? table(["Niche", "Researched", "Sent", "Replies", "Interested"], nicheRows)
                 : '<p class="muted">Research a niche first.</p>') + "</section>" +
      '<section class="card"><h2>By idea</h2>' +
      table(["Idea", "Status", "Sent", "Interested", "Score boost"], ideaRows) + "</section>" +
      '<section class="card"><h2>Replies by type</h2>' +
      (intentRows ? table(["Type", "Count"], intentRows)
                  : '<p class="muted">No replies yet.</p>') + "</section>";
  }

  function pageFreeCheck() {
    var fc = state.freeCheck;
    return "<h1>Free check</h1>" +
      '<p class="muted">Enter one business website. Resultora runs the same website ' +
      "checks and makes a simple one-page report. A person reviews it before it goes out. " +
      "The check is free and we won't bill for it.</p>" +
      '<section class="card"><form id="freecheck-form">' +
      '<label for="fc-name">Business name</label>' +
      '<input id="fc-name" name="name" placeholder="e.g. Alpha Eats">' +
      '<label for="fc-url">Website</label>' +
      '<input id="fc-url" name="url" required placeholder="e.g. alpha.example">' +
      '<label for="fc-city">City</label>' +
      '<input id="fc-city" name="city" placeholder="e.g. Leeds">' +
      '<button class="btn" type="submit">Run free check</button></form></section>' +
      (fc
        ? '<section class="card" id="freecheck-report"><h2>Free check for ' + esc(fc.name) + "</h2>" +
          '<p class="muted">' + esc(fc.url) + " · checked " + esc(gmailDate(fc.checked_at)) +
          " · website " + (fc.website_opens ? "opens" : "does not open") + "</p>" +
          (fc.noticed && fc.noticed.length
            ? "<h3>What Resultora noticed</h3><ul>" + fc.noticed.map(function (item) {
                return "<li>" + esc(item) + "</li>";
              }).join("") + "</ul>" : "") +
          fc.findings.map(function (f) {
            return "<h3>" + esc(f.title) + "</h3><p>" + esc(f.proof) + "</p>" +
              '<p class="muted">What it may cost: ' + esc(f.cost) + "</p>";
          }).join("") +
          "<p><strong>Fix this first:</strong> " + esc(fc.fix_first) + "</p>" +
          '<label for="fc-text">One-page report (copy or print)</label>' +
          '<textarea id="fc-text" rows="14" readonly>' + esc(fc.report_text) + "</textarea>" +
          '<div class="btn-row"><button class="btn small-btn" data-action="copy-freecheck">Copy report</button>' +
          '<button class="btn small-btn secondary" data-action="print-freecheck">Print</button></div></section>'
        : "");
  }

  function pageTestAi() {
    var data = state.ideasData || { ideas: [] };
    var ideaOptions = data.ideas.filter(function (i) { return i.active; })
      .map(function (i) {
        return '<option value="' + esc(i.id) + '">' + esc(i.title) + "</option>";
      }).join("");
    var result = state.testAi;
    return "<h1>Test the AI</h1>" +
      '<div class="notice warn" role="status"><strong>Test only.</strong> ' +
      "Nothing here is saved and nothing is sent.</div>" +
      '<section class="card"><form id="testai-form">' +
      '<label for="ta-niche">Niche</label>' +
      '<select id="ta-niche" name="niche">' + nicheOptions("Restaurants") + "</select>" +
      '<label for="ta-business">Sample business name</label>' +
      '<input id="ta-business" name="business_name" placeholder="e.g. Alpha Eats">' +
      '<label for="ta-city">City</label>' +
      '<input id="ta-city" name="city" placeholder="e.g. Leeds">' +
      '<label for="ta-problem">Sample proven detail</label>' +
      '<select id="ta-problem" name="problem_id">' + ideaOptions + "</select>" +
      '<label for="ta-detail">Proof detail (optional)</label>' +
      '<input id="ta-detail" name="detail" placeholder="What exactly was proven?">' +
      '<label for="ta-facts">What the business does (optional)</label>' +
      '<input id="ta-facts" name="facts" placeholder="e.g. serves fresh Nigerian food">' +
      '<label for="ta-offerings">Specific offerings found (optional, comma separated)</label>' +
      '<input id="ta-offerings" name="offerings" placeholder="e.g. jollof rice, grilled tilapia, family platters">' +
      '<label for="ta-street">Street found (optional)</label>' +
      '<input id="ta-street" name="street" placeholder="e.g. 214 Camden High Street">' +
      '<label for="ta-angle">Draft angle</label>' +
      '<select id="ta-angle" name="angle">' +
      '<option value="auto">Auto — 3 angles</option>' +
      '<option value="observation">Observation-led</option>' +
      '<option value="money_leak">Money-leak</option>' +
      '<option value="helpful">Helpful-question</option>' +
      '<option value="shorter">Shorter</option></select>' +
      '<button class="btn" type="submit">Write test draft</button></form></section>' +
      (result
        ? '<section class="card"><h2>Test draft</h2>' +
          '<p><span class="badge amber">Test — not saved, not sent</span> ' +
          '<span class="badge">' + esc(result.label) + '</span> ' +
          '<span class="badge">' + esc(result.problem_title) + "</span></p>" +
          (result.noticed && result.noticed.length
            ? "<h3>What Resultora noticed</h3><ul>" + result.noticed.map(function (item) {
                return "<li>" + esc(item) + "</li>";
              }).join("") + "</ul>" : "") +
          '<p><span class="badge">quality ' + (result.quality_score || 0) + "/100</span> " +
          '<span class="badge">' + esc(result.angle_label || result.angle || "") + "</span></p>" +
          (result.quality_notes
            ? '<p class="muted small"><strong>Why this may get a reply:</strong> ' +
              esc(result.quality_notes) + "</p>" : "") +
          "<p><strong>Subject:</strong> " + esc(result.subject) + "</p>" +
          '<div class="notice" role="status">' +
          esc(result.body).replace(/\n/g, "<br>") + "</div>" +
          ((result.variants || []).length
            ? "<h3>All versions</h3>" + result.variants.map(function (v) {
                return '<section class="card" style="margin:10px 0"><p>' +
                  '<span class="badge">' + esc(v.angle_label || ANGLE_LABELS[v.angle] || v.angle) + "</span> " +
                  '<span class="badge">quality ' + (v.score || v.quality_score || 0) + "/100</span></p>" +
                  "<p><strong>Subject:</strong> " + esc(v.subject) + "</p>" +
                  '<p class="muted small"><strong>Why it may get a reply:</strong> ' +
                  esc(v.why || v.quality_notes || "") + "</p>" +
                  '<div class="notice" role="status">' +
                  esc(v.body).replace(/\n/g, "<br>") + "</div></section>";
              }).join("") : "") +
          "</section>"
        : "");
  }

  function pageFeedback() {
    var rows = state.feedback.map(function (f) {
      return '<div class="row"><div style="flex:1;min-width:220px">' +
        '<span class="badge' + (f.status === "done" ? " green" : " amber") + '">' +
        esc(f.status) + "</span> " + esc(f.message) +
        '<br><span class="muted small">' + esc(f.author_name) + " · " +
        esc(gmailDate(f.created_at)) + "</span></div>" +
        (isOwner() && f.status === "open"
          ? '<button class="btn small-btn" data-action="feedback-done" data-id="' + f.id + '">Mark done</button>'
          : "") + "</div>";
    }).join("");
    return "<h1>Feedback</h1>" +
      '<p class="muted">Tell the owner what you liked, what confused you, what is broken, ' +
      "and what is missing." + (isOwner() ? " You see everyone's feedback." : " Only you and the owner see yours.") + "</p>" +
      '<section class="card"><form id="feedback-form">' +
      '<label for="feedback-text">Your feedback</label>' +
      '<textarea id="feedback-text" name="message" rows="4" required></textarea>' +
      '<button class="btn" type="submit">Send feedback</button></form></section>' +
      '<section class="card"><h2>' + (isOwner() ? "Team feedback" : "Your feedback") +
      " (" + state.feedback.length + ")</h2>" +
      (rows || '<p class="muted">No feedback yet.</p>') + "</section>";
  }


  function renderShell() {
    var body;
    switch (state.page) {
      case "dashboard": body = pageDashboard(); break;
      case "starthere": body = pageStartHere(); break;
      case "gmails": body = pageGmails(); break;
      case "team": body = pageTeam(); break;
      case "businesses": body = pageBusinesses(); break;
      case "ideas": body = pageIdeas(); break;
      case "replies": body = pageReplies(); break;
      case "reports": body = pageReports(); break;
      case "freecheck": body = pageFreeCheck(); break;
      case "testai": body = pageTestAi(); break;
      case "feedback": body = pageFeedback(); break;
      case "settings": body = pageSettings(); break;
      case "mypage": body = isOwner() ? pageMyPage() : pageDashboard(); break;
      default: body = pageDashboard();
    }
    app.innerHTML = '<div class="shell">' + navHtml() +
      '<main class="main">' + messageHtml() + body + "</main></div>";
  }

  function render() {
    if (!state.profile) { renderAuth(); return; }
    if (state.profile.status === "pending") { renderPending(); return; }
    if (state.profile.status === "rejected") { renderRejected(); return; }
    if (state.profile.must_change_password) { renderMustChange(); return; }
    renderShell();
  }

  // ----------------------------------------------------------
  // Actions
  // ----------------------------------------------------------

  function doAuth(form) {
    var email = form.email.value.trim();
    var password = form.password.value;
    var signup = state.authMode === "signup";
    var name = signup ? form.name.value.trim() : "";
    if (signup && !name) {
      setMessage("warn", "Please write your name."); render(); return;
    }
    if (signup && password.length < 8) {
      setMessage("warn", "Please use a password with at least 8 characters.");
      render(); return;
    }
    state.busy = true; setMessage(null); render();
    api(signup ? "/api/signup" : "/api/login", {
      method: "POST",
      body: signup ? { name: name, email: email, password: password }
                   : { email: email, password: password },
    }).then(function () {
      state.busy = false;
      return refresh();
    }).catch(function (error) {
      state.busy = false;
      setMessage("error", friendlyError(error));
      render();
    });
  }

  function updateProfileStatus(id, status) {
    api("/api/team/" + encodeURIComponent(id) + "/" +
        (status === "approved" ? "approve" : "reject"), { method: "POST" })
      .then(function () {
        setMessage("good", status === "approved"
          ? "Approved. They can now log in and see Resultora."
          : "Done. They no longer have access.");
        return refresh();
      })
      .catch(function (error) {
        setMessage("error", friendlyError(error));
        render();
      });
  }

  function updateSettings(patch, doneText) {
    api("/api/settings", { method: "PATCH", body: patch })
      .then(function () {
        setMessage("good", doneText);
        return refresh();
      })
      .catch(function (error) {
        setMessage("error", friendlyError(error));
        render();
      });
  }

  app.addEventListener("submit", function (event) {
    event.preventDefault();
    var form = event.target;
    if (form.id === "auth-form") { doAuth(form); return; }

    if (form.id === "name-form") {
      api("/api/me", { method: "PATCH", body: { name: form.name.value.trim() } })
        .then(function () {
          setMessage("good", "Name saved.");
          return refresh();
        })
        .catch(function (error) { setMessage("error", friendlyError(error)); render(); });
      return;
    }

    if (form.id === "research-form") {
      var own = form.niche.value === "__own__";
      state.researchForm = {
        niche: form.niche.value,
        own_niche: form.own_niche.value.trim(),
        city: form.city.value.trim(),
        country: form.country.value.trim(),
        count: parseInt(form.count.value, 10),
        need: form.need.value,
        sources: [
          form.source_overture.checked ? "overture" : "",
          form.source_openstreetmap.checked ? "openstreetmap" : "",
          form.source_registers.checked ? "registers" : "",
        ].filter(Boolean),
      };
      if (!state.researchForm.sources.length) {
        setMessage("warn",
          "Please tick at least one research source: Overture Maps, " +
          "OpenStreetMap, or Official registers.");
        render(); return;
      }
      if (own && !state.researchForm.own_niche) {
        setMessage("warn", "Please write your own niche, or pick one from the list.");
        render(); return;
      }
      if (!state.researchForm.city) {
        setMessage("warn", "Please write a city to search in.");
        render(); return;
      }
      state.busyResearch = true; setMessage(null); render();
      api("/api/research/run", {
        method: "POST",
        body: {
          niche: own ? "" : state.researchForm.niche,
          own_niche: own ? state.researchForm.own_niche : "",
          city: state.researchForm.city,
          country: state.researchForm.country,
          count: state.researchForm.count,
          need: state.researchForm.need,
          sources: state.researchForm.sources,
        },
      }).then(function (data) {
        state.busyResearch = false;
        state.businesses = data.businesses || [];
        state.runs = data.runs || [];
        setMessage("good",
          "Research done: found " + data.run.found_count +
          ", kept " + data.run.kept_count +
          ", left out " + data.run.excluded_count + "." +
          ((data.run.source_notes || []).length
            ? " " + data.run.source_notes.join(" ") : "") +
          " Review each draft below — nothing has been sent.");
        render();
      }).catch(function (error) {
        state.busyResearch = false;
        setMessage("error", friendlyError(error));
        render();
      });
      return;
    }

    if (form.id === "must-change-form" || form.id === "password-form") {
      api("/api/me/password", { method: "POST", body: {
        current_password: form.current_password.value,
        new_password: form.new_password.value,
      } }).then(function (data) {
        setMessage("good", data.message || "Password changed.");
        return refresh();
      }).catch(function (error) { setMessage("error", friendlyError(error)); render(); });
      return;
    }
    if (form.id === "freecheck-form") {
      setMessage(null);
      api("/api/free-check", { method: "POST", body: {
        name: form.name.value.trim(), url: form.url.value.trim(),
        city: form.city.value.trim(),
      } }).then(function (data) {
        state.freeCheck = data;
        setMessage("good", "Free check done. Review it before sending it to anyone.");
        render();
      }).catch(function (error) { setMessage("error", friendlyError(error)); render(); });
      return;
    }
    if (form.id === "testai-form") {
      api("/api/test-ai", { method: "POST", body: {
        niche: form.niche.value === "__own__" ? "Your own niche" : form.niche.value,
        business_name: form.business_name.value.trim(),
        city: form.city.value.trim(),
        problem_id: form.problem_id.value,
        detail: form.detail.value.trim(),
        facts: form.facts.value.trim(),
        offerings: form.offerings ? form.offerings.value.trim() : "",
        street: form.street ? form.street.value.trim() : "",
        angle: form.angle ? form.angle.value : "auto",
      } }).then(function (data) {
        state.testAi = data;
        setMessage("good", data.message);
        render();
      }).catch(function (error) { setMessage("error", friendlyError(error)); render(); });
      return;
    }
    if (form.id === "feedback-form") {
      api("/api/feedback", { method: "POST",
        body: { message: form.message.value.trim() } })
        .then(function (data) {
          state.feedback = data.feedback || state.feedback;
          setMessage("good", data.message);
          render();
        }).catch(function (error) { setMessage("error", friendlyError(error)); render(); });
      return;
    }
    if (form.id === "lesson-form") {
      api("/api/lessons", { method: "POST",
        body: { lesson: form.lesson.value.trim() } })
        .then(function (data) {
          state.lessons = data.lessons || state.lessons;
          setMessage("good", data.message);
          render();
        }).catch(function (error) { setMessage("error", friendlyError(error)); render(); });
      return;
    }
    if (form.id === "idea-form") {
      api("/api/ideas", { method: "POST", body: {
        title: form.title.value.trim(), sign: form.sign.value.trim(),
        cost: form.cost.value.trim(), service: form.service.value.trim(),
        question: form.question.value.trim(),
      } }).then(function (data) {
        state.ideasData = data;
        setMessage("good", data.message);
        render();
      }).catch(function (error) { setMessage("error", friendlyError(error)); render(); });
      return;
    }
    if (form.classList && form.classList.contains("idea-edit-form")) {
      api("/api/ideas/" + encodeURIComponent(form.getAttribute("data-id")), {
        method: "PATCH", body: {
          title: form.title.value.trim(), sign: form.sign.value.trim(),
          cost: form.cost.value.trim(), service: form.service.value.trim(),
          question: form.question.value.trim(),
        } }).then(function (data) {
          state.ideasData = data;
          setMessage("good", data.message);
          render();
        }).catch(function (error) { setMessage("error", friendlyError(error)); render(); });
      return;
    }

    if (form.id === "send-ready-business-form") {
      updateSettings({
        business_name: form.business_name.value.trim(),
        business_address: form.business_address.value.trim(),
      }, "Business name and address saved. That checklist item is ready now.");
      return;
    }
    if (form.id === "business-form") {
      updateSettings({
        business_name: form.business_name.value.trim(),
        business_address: form.business_address.value.trim(),
      }, "Business details saved.");
    }
  });

  app.addEventListener("click", function (event) {
    var el = event.target.closest("[data-action]");
    if (!el) return;
    var action = el.getAttribute("data-action");

    if (action === "auth-switch") {
      event.preventDefault();
      state.authMode = el.getAttribute("data-mode");
      setMessage(null); render();
    } else if (action === "nav") {
      state.page = el.getAttribute("data-page");
      state.menuOpen = false;
      setMessage(null); render();
      window.scrollTo(0, 0);
    } else if (action === "menu") {
      state.menuOpen = !state.menuOpen; render();
    } else if (action === "logout") {
      api("/api/logout", { method: "POST" }).catch(function () {}).then(function () {
        state.profile = null;
        state.settings = null; state.team = []; state.gmails = [];
        state.businesses = []; state.runs = []; state.ideasData = null;
        state.dashboard = null; state.reports = null; state.followUps = [];
        state.replies = []; state.feedback = []; state.lessons = [];
        state.page = "dashboard";
        setMessage("good", "You are logged out.");
        render();
      });
    } else if (action === "refresh") {
      setMessage(null); refresh();
    } else if (action === "approve") {
      updateProfileStatus(el.getAttribute("data-id"), "approved");
    } else if (action === "reject") {
      if (window.confirm("Remove this person's access to Resultora?")) {
        updateProfileStatus(el.getAttribute("data-id"), "rejected");
      }
    } else if (action === "remove") {
      if (window.confirm("Remove this person completely?")) {
        api("/api/team/" + encodeURIComponent(el.getAttribute("data-id")) + "/remove",
            { method: "POST" })
          .then(function () {
            setMessage("good", "Person removed.");
            return refresh();
          })
          .catch(function (error) { setMessage("error", friendlyError(error)); render(); });
      }
    } else if (action === "gmail-test") {
      var testId = el.getAttribute("data-id");
      state.busyGmail = testId; setMessage(null); render();
      api("/api/gmail-accounts/" + encodeURIComponent(testId) + "/test",
          { method: "POST" })
        .then(function (data) {
          state.busyGmail = null;
          setMessage("good", data.message || "Test email sent. Check that inbox.");
          return refresh();
        })
        .catch(function (error) {
          state.busyGmail = null;
          setMessage("error", friendlyError(error));
          render();
        });
    } else if (action === "gmail-disconnect") {
      var discId = el.getAttribute("data-id");
      var gmail = state.gmails.filter(function (g) { return g.id === discId; })[0];
      if (window.confirm("Disconnect " + (gmail ? gmail.email : "this Gmail") +
          "?\n\nResultora will forget its Google connection. You can connect it again later.")) {
        state.busyGmail = discId; setMessage(null); render();
        api("/api/gmail-accounts/" + encodeURIComponent(discId) + "/disconnect",
            { method: "POST" })
          .then(function () {
            state.busyGmail = null;
            setMessage("good", "Gmail disconnected. Resultora has forgotten its connection.");
            return refresh();
          })
          .catch(function (error) {
            state.busyGmail = null;
            setMessage("error", friendlyError(error));
            render();
          });
      }
    } else if (action === "enable-real-sending") {
      if (window.confirm("Turn Real sending ON?\n\nApproved messages can then be sent when a person taps Send. Nothing is auto-sent.")) {
        updateSettings({ real_sending: true }, "Real sending is ON.");
      }
    } else if (action === "lift-pause") {
      updateSettings({ paused: false }, "Pause lifted. The team can send again.");
    } else if (action === "copy-research") {
      var copyBiz = state.businesses.filter(function (b) {
        return b.id === el.getAttribute("data-id");
      })[0];
      if (copyBiz) {
        copyTextToClipboard(researchTextForBusiness(copyBiz, true),
          "Research for " + copyBiz.name + " copied. Give it to another AI, then paste its message back into the draft.");
      }
    } else if (action === "copy-all-research") {
      copyTextToClipboard(allResearchText(),
        "All research copied (" + Math.min(state.businesses.length, 50) +
        " businesses, ones with email first). Give it to another AI.");
    } else if (action === "approve-all") {
      var approveCount = myDraftsWithEmail().length;
      if (!window.confirm(
        "Tick all 3 checks + Approve all drafts with email?\n\n" +
        "This ticks still open, independent and right person, and approves " +
        approveCount + " of your draft(s) that have an email.\n\n" +
        "Only do this after you have checked the businesses. Nothing will be sent yet.")) return;
      state.busyBulk = "approve-all"; setMessage(null); render();
      api("/api/drafts/approve-all", { method: "POST" })
        .then(function (data) {
          state.busyBulk = null;
          state.businesses = data.businesses || state.businesses;
          state.runs = data.runs || state.runs;
          var reasons = Object.keys(data.skipped || {}).map(function (k) {
            return k.replace(/_/g, " ") + ": " + data.skipped[k];
          });
          setMessage("good", data.message +
            (reasons.length ? " Skipped — " + reasons.join("; ") + "." : ""));
          render();
        })
        .catch(function (error) {
          state.busyBulk = null;
          setMessage("error", friendlyError(error)); render();
        });
    } else if (action === "send-all-approved") {
      var bulkSelect = document.getElementById("bulk-gmail");
      var bulkGmailId = bulkSelect ? bulkSelect.value : "";
      var bulkGmail = state.gmails.filter(function (g) {
        return g.id === bulkGmailId;
      })[0];
      var sendCount = myApprovedReady().length;
      if (!bulkGmailId) {
        setMessage("warn", "Connect a Gmail first, then choose it above Send all approved.");
        render(); return;
      }
      if (!window.confirm(
        "Send all approved now?\n\n" + sendCount +
        " approved email(s) will be sent one by one.\nFrom: " +
        (bulkGmail ? bulkGmail.email : bulkGmailId) +
        "\n\nLimits, pause, Real sending and the stop list are checked for each one.")) return;
      state.busyBulk = "send-all";
      setMessage("warn", "Sending approved emails one by one… please wait.");
      render();
      api("/api/drafts/send-all", { method: "POST",
            body: { gmail_account_id: bulkGmailId } })
        .then(function (data) {
          state.busyBulk = null;
          setMessage(data.sent ? "good" : "warn", data.message);
          return refresh();
        })
        .catch(function (error) {
          state.busyBulk = null;
          setMessage("error", friendlyError(error)); render();
        });
    } else if (action === "make-my-message") {
      var makeBizId = el.getAttribute("data-id");
      state.busyDraft = makeBizId; setMessage(null); render();
      api("/api/businesses/" + encodeURIComponent(makeBizId) + "/my-draft",
          { method: "POST" })
        .then(function (data) {
          state.busyDraft = null;
          state.businesses = data.businesses || state.businesses;
          state.runs = data.runs || state.runs;
          setMessage("good", data.message ||
            "Your own draft is ready. Approve and send it yourself.");
          render();
        })
        .catch(function (error) {
          state.busyDraft = null;
          setMessage("error", friendlyError(error)); render();
        });
    } else if (action === "draft-paste") {
      var pasteId = el.getAttribute("data-id");
      var pasteNode = document.getElementById("paste-" + pasteId);
      var pasteText = pasteNode ? pasteNode.value : "";
      if (!pasteText.trim()) {
        setMessage("warn", "Paste the message from the other AI first, then tap Auto-fill draft.");
        render(); return;
      }
      el.disabled = true;
      api("/api/drafts/" + encodeURIComponent(pasteId) + "/paste", {
        method: "POST", body: { text: pasteText },
      }).then(function (data) {
        state.businesses = data.businesses || state.businesses;
        state.runs = data.runs || state.runs;
        setMessage(data.warnings && data.warnings.length ? "warn" : "good",
          data.message +
          (data.warnings && data.warnings.length
            ? " Warning: " + data.warnings.join(" ") : ""));
        render();
      }).catch(function (error) {
        setMessage("error", friendlyError(error)); render();
      });
    } else if (action === "draft-approve-send") {
      var asId = el.getAttribute("data-id");
      var asRead = function (prefix) {
        return document.getElementById(prefix + asId) || {};
      };
      var asPayload = {
        subject: asRead("subject-").value || "",
        body: asRead("body-").value || "",
        still_open: !!asRead("open-").checked,
        independent: !!asRead("ind-").checked,
        right_person: !!asRead("right-").checked,
      };
      if (!(asPayload.still_open && asPayload.independent && asPayload.right_person)) {
        setMessage("warn",
          "Before Approve & send, tick all three: still open, independent, and right person.");
        render(); return;
      }
      var asSelect = document.getElementById("send-gmail-" + asId);
      var asGmailId = asSelect ? asSelect.value : "";
      var asGmail = state.gmails.filter(function (g) {
        return g.id === asGmailId;
      })[0];
      if (!asGmailId) {
        setMessage("warn", "Connect a Gmail first, then choose it here.");
        render(); return;
      }
      var asConfirm = "Approve and send this email now?\n\n" +
        "From: " + (asGmail ? asGmail.email : asGmailId) + "\n" +
        "To: " + el.getAttribute("data-email") + " (" +
        el.getAttribute("data-business") + ")\n" +
        "Subject: " + asPayload.subject + "\n\n" + asPayload.body;
      if (!window.confirm(asConfirm)) return;
      el.disabled = true;
      api("/api/drafts/" + encodeURIComponent(asId) + "/approve-and-send", {
        method: "POST",
        body: Object.assign({}, asPayload, { gmail_account_id: asGmailId }),
      }).then(function (data) {
        setMessage("good", data.message || "Approved and sent.");
        return refresh();
      }).catch(function (error) {
        setMessage("error", friendlyError(error)); render();
      });
    } else if (action === "draft-variant") {
      var variantDraftId = el.getAttribute("data-id");
      api("/api/drafts/" + encodeURIComponent(variantDraftId), {
        method: "PATCH",
        body: { variant_index: parseInt(el.getAttribute("data-index"), 10) },
      }).then(function (data) {
        state.businesses = data.businesses || state.businesses;
        state.runs = data.runs || state.runs;
        setMessage("good", "Draft version chosen. Review it, tick the three checks, then approve.");
        render();
      }).catch(function (error) {
        setMessage("error", friendlyError(error));
        render();
      });
    } else if (action === "draft-regenerate") {
      var regenId = el.getAttribute("data-id");
      var angleNode = document.getElementById("regen-angle-" + regenId);
      state.busyDraft = regenId; setMessage(null); render();
      api("/api/drafts/" + encodeURIComponent(regenId) + "/regenerate", {
        method: "POST",
        body: { angle: angleNode ? angleNode.value : "auto" },
      }).then(function (data) {
        state.busyDraft = null;
        state.businesses = data.businesses || state.businesses;
        state.runs = data.runs || state.runs;
        setMessage("good", data.message || "New draft versions are ready.");
        render();
      }).catch(function (error) {
        state.busyDraft = null;
        setMessage("error", friendlyError(error));
        render();
      });
    } else if (action === "draft-save" || action === "draft-approve" ||
               action === "draft-reject") {
      var draftId = el.getAttribute("data-id");
      var read = function (prefix) {
        var node = document.getElementById(prefix + draftId);
        return node || {};
      };
      var payload = {
        subject: read("subject-").value || "",
        body: read("body-").value || "",
        still_open: !!read("open-").checked,
        independent: !!read("ind-").checked,
        right_person: !!read("right-").checked,
      };
      if (action === "draft-approve" &&
          !(payload.still_open && payload.independent && payload.right_person)) {
        setMessage("warn",
          "Before approving, tick all three: still open, independent, and right person.");
        render(); return;
      }
      if (action === "draft-reject" &&
          !window.confirm("Reject this draft? The business stays on the team list so nobody else emails it.")) {
        return;
      }
      var request = action === "draft-save"
        ? api("/api/drafts/" + encodeURIComponent(draftId),
              { method: "PATCH", body: payload })
        : api("/api/drafts/" + encodeURIComponent(draftId) + "/" +
              (action === "draft-approve" ? "approve" : "reject"),
              { method: "POST", body: payload });
      request.then(function (data) {
        state.businesses = data.businesses || state.businesses;
        state.runs = data.runs || state.runs;
        setMessage("good", action === "draft-approve"
          ? (data.message || "Approved. Ready to send.")
          : action === "draft-reject" ? "Draft rejected." : "Draft saved.");
        render();
      }).catch(function (error) {
        setMessage("error", friendlyError(error));
        render();
      });
    } else if (action === "draft-send" || action === "followup-send" ||
               action === "reply-send") {
      var sendId = el.getAttribute("data-id");
      var prefix = action === "draft-send" ? "send-gmail-"
        : action === "followup-send" ? "fu-gmail-" : "reply-gmail-";
      var subjectPrefix = action === "draft-send" ? "subject-"
        : action === "followup-send" ? "fu-subject-" : "reply-subject-";
      var bodyPrefix = action === "draft-send" ? "body-"
        : action === "followup-send" ? "fu-body-" : "reply-body-";
      var gmailSelect = document.getElementById(prefix + sendId);
      var gmailId = gmailSelect ? gmailSelect.value : "";
      var chosen = state.gmails.filter(function (g) { return g.id === gmailId; })[0];
      var subjectNode = document.getElementById(subjectPrefix + sendId);
      var bodyNode = document.getElementById(bodyPrefix + sendId);
      if (!gmailId) {
        setMessage("warn", "Connect a Gmail first, then choose it here.");
        render(); return;
      }
      var confirmText = "Send this email now?\n\n" +
        "From: " + (chosen ? chosen.email : gmailId) + "\n" +
        "To: " + el.getAttribute("data-email") + " (" + el.getAttribute("data-business") + ")\n" +
        "Subject: " + (subjectNode ? subjectNode.value : "") + "\n\n" +
        (bodyNode ? bodyNode.value : "");
      if (!window.confirm(confirmText)) return;
      var sendPath = action === "draft-send"
        ? "/api/drafts/" + encodeURIComponent(sendId) + "/send"
        : action === "followup-send"
          ? "/api/follow-ups/" + encodeURIComponent(sendId) + "/send"
          : "/api/replies/" + encodeURIComponent(sendId) + "/send";
      el.disabled = true;
      api(sendPath, { method: "POST", body: { gmail_account_id: gmailId } })
        .then(function (data) {
          setMessage("good", data.message || "Sent.");
          return refresh();
        }).catch(function (error) {
          setMessage("error", friendlyError(error)); render();
        });
    } else if (action.indexOf("followup-") === 0 || action.indexOf("reply-") === 0) {
      var isFollow = action.indexOf("followup-") === 0;
      var itemId = el.getAttribute("data-id");
      var verb = action.split("-")[1];
      if (verb === "reject" && !window.confirm("Reject this? It will not be sent.")) return;
      var sp = isFollow ? "fu-subject-" : "reply-subject-";
      var bp = isFollow ? "fu-body-" : "reply-body-";
      var sNode = document.getElementById(sp + itemId);
      var bNode = document.getElementById(bp + itemId);
      var payload = isFollow
        ? { subject: sNode ? sNode.value : "", body: bNode ? bNode.value : "" }
        : { draft_subject: sNode ? sNode.value : "", draft_body: bNode ? bNode.value : "" };
      var itemPath = (isFollow ? "/api/follow-ups/" : "/api/replies/") +
        encodeURIComponent(itemId) +
        (verb === "save" ? "" : "/" + verb);
      api(itemPath, { method: verb === "save" ? "PATCH" : "POST", body: payload })
        .then(function (data) {
          if (data.follow_ups) state.followUps = data.follow_ups;
          if (data.replies) state.replies = data.replies;
          setMessage("good", data.message || "Saved.");
          render();
        }).catch(function (error) { setMessage("error", friendlyError(error)); render(); });
    } else if (action === "check-replies") {
      setMessage(null); render();
      api("/api/replies/check", { method: "POST" })
        .then(function (data) {
          state.replies = data.replies || state.replies;
          state.followUps = data.follow_ups || state.followUps;
          state.page = "replies";
          setMessage("good", data.message);
          render();
        }).catch(function (error) { setMessage("error", friendlyError(error)); render(); });
    } else if (action === "feedback-done") {
      api("/api/feedback/" + encodeURIComponent(el.getAttribute("data-id")) + "/done",
          { method: "POST" })
        .then(function (data) {
          state.feedback = data.feedback || state.feedback;
          setMessage("good", "Feedback marked done.");
          render();
        }).catch(function (error) { setMessage("error", friendlyError(error)); render(); });
    } else if (action === "lesson-undo" || action === "lesson-restore") {
      api("/api/lessons/" + encodeURIComponent(el.getAttribute("data-id")) + "/" +
          (action === "lesson-undo" ? "undo" : "restore"), { method: "POST" })
        .then(function (data) {
          state.lessons = data.lessons || state.lessons;
          setMessage("good", action === "lesson-undo" ? "Lesson undone." : "Lesson restored.");
          render();
        }).catch(function (error) { setMessage("error", friendlyError(error)); render(); });
    } else if (action === "idea-toggle") {
      api("/api/ideas/" + encodeURIComponent(el.getAttribute("data-id")), {
        method: "PATCH", body: { active: el.getAttribute("data-active") === "1" } })
        .then(function (data) {
          state.ideasData = data;
          setMessage("good", "Idea saved.");
          render();
        }).catch(function (error) { setMessage("error", friendlyError(error)); render(); });
    } else if (action === "reset-password") {
      var temporary = window.prompt(
        "Write a temporary password for this person (at least 8 characters).\n" +
        "Give it to them safely. They must change it when they log in.");
      if (!temporary) return;
      api("/api/team/" + encodeURIComponent(el.getAttribute("data-id")) + "/reset-password",
          { method: "POST", body: { temporary_password: temporary } })
        .then(function (data) {
          setMessage("good", data.message);
          render();
        }).catch(function (error) { setMessage("error", friendlyError(error)); render(); });
    } else if (action === "logout-everywhere") {
      api("/api/me/logout-everywhere", { method: "POST" })
        .then(function (data) {
          setMessage("good", data.message);
          return refresh();
        }).catch(function (error) { setMessage("error", friendlyError(error)); render(); });
    } else if (action === "copy-freecheck") {
      var fcText = document.getElementById("fc-text");
      var doneCopy = function () { setMessage("good", "Report copied."); render(); };
      if (navigator.clipboard && navigator.clipboard.writeText && fcText) {
        navigator.clipboard.writeText(fcText.value).then(doneCopy, function () {
          fcText.select(); document.execCommand("copy"); doneCopy();
        });
      } else if (fcText) {
        fcText.select(); document.execCommand("copy"); doneCopy();
      }
    } else if (action === "print-freecheck") {
      window.print();
    } else if (action === "copy-link") {
      var input = document.getElementById("team-link");
      var done = function () { setMessage("good", "Team link copied."); render(); };
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(teamLink()).then(done, function () {
          input.select(); document.execCommand("copy"); done();
        });
      } else {
        input.select(); document.execCommand("copy"); done();
      }
    }
  });

  app.addEventListener("change", function (event) {
    var el = event.target;

    if (el.id === "real-sending") {
      if (el.checked && !window.confirm(
        "Turn Real sending ON?\n\nApproved messages can then be sent when a person taps Send. " +
        "Nothing is auto-sent. Only turn it on when you are ready.")) {
        el.checked = false; return;
      }
      updateSettings({ real_sending: el.checked },
        el.checked ? "Real sending is ON." : "Real sending is Off. No real email can go out.");
      return;
    }

    if (el.id === "paused") {
      updateSettings({ paused: el.checked },
        el.checked ? "Paused. All outreach is stopped for everyone."
                   : "Pause lifted. The team can work again.");
      return;
    }

    var warmId = el.getAttribute && el.getAttribute("data-gmail-warmup");
    if (warmId) {
      api("/api/gmail-accounts/" + encodeURIComponent(warmId), {
          method: "PATCH", body: { warmup_enabled: !!el.checked } })
        .then(function () {
          setMessage("good", el.checked
            ? "Warm-up on: 5 a day at first, growing to the daily limit over 21 days."
            : "Warm-up off.");
          return refresh();
        })
        .catch(function (error) { setMessage("error", friendlyError(error)); render(); });
      return;
    }
    var warmDayId = el.getAttribute && el.getAttribute("data-gmail-warmday");
    if (warmDayId) {
      api("/api/gmail-accounts/" + encodeURIComponent(warmDayId), {
          method: "PATCH", body: { warmup_day: parseInt(el.value, 10) || 0 } })
        .then(function () {
          setMessage("good", "Warm-up day saved.");
          return refresh();
        })
        .catch(function (error) { setMessage("error", friendlyError(error)); render(); });
      return;
    }
    var gmailId = el.getAttribute && el.getAttribute("data-gmail-limit");
    if (gmailId) {
      api("/api/gmail-accounts/" + encodeURIComponent(gmailId), {
          method: "PATCH", body: { daily_limit: parseInt(el.value, 10) } })
        .then(function () {
          setMessage("good", "Daily limit saved.");
          return refresh();
        })
        .catch(function (error) { setMessage("error", friendlyError(error)); render(); });
    }
  });

  // ----------------------------------------------------------
  // Start
  // ----------------------------------------------------------

  // Coming back from Google: /#gmail?connected=... or ?error=...
  (function readGmailReturn() {
    var hash = window.location.hash || "";
    if (hash.indexOf("#gmail") !== 0) return;
    state.page = "gmails";
    var params = new URLSearchParams(hash.slice(hash.indexOf("?") + 1));
    var connectedEmail = params.get("connected");
    var error = params.get("error");
    if (connectedEmail && params.get("reply_reading")) {
      setMessage("good", connectedEmail + " can now read replies to emails Resultora sent. " +
        "Tap Check now on the Replies page.");
    } else if (connectedEmail) {
      setMessage("good", connectedEmail + " is connected (send-only). " +
        "Now send yourself a test email to check it works.");
    } else if (error) {
      var errors = {
        cancelled: "Google sign-in was cancelled, so no Gmail was connected.",
        state: "That Google sign-in link was old or already used. Please tap Connect a Gmail and try again.",
        google: "Google could not finish connecting that Gmail. Please try again.",
        no_refresh: "Google did not give Resultora permission to stay connected. " +
          "In your Google Account, open Security, then third-party access, remove Resultora, " +
          "then tap Connect a Gmail and try again.",
        in_use: "That Gmail is already connected by someone on the team, so it cannot be connected again. " +
          "Each Gmail belongs to one person.",
        full: "You already have 10 Gmails, the maximum. Disconnect one before connecting another.",
        wrong_gmail: "That was a different Gmail. Reply reading must be enabled for the same Gmail you tapped.",
        no_readonly: "Google did not give reply-reading permission, so that Gmail stays send-only.",
      };
      setMessage("error", errors[error] || errors.google);
    }
    if (window.history && window.history.replaceState) {
      window.history.replaceState(null, "",
        window.location.pathname + window.location.search);
    }
  })();

  refresh();
})();
