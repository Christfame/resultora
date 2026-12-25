// ============================================================
// Resultora — Step 4: accounts + Gmail connect + research
// Sign up / log in, owner approval, team list, connect your own
// Gmails on Google's page, send a test email to yourself, owner
// switches, business research with unique drafts and approval.
// Nothing here can email a real business yet.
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
    busyResearch: false,
    researchForm: { niche: "Restaurants", own_niche: "", city: "",
                    country: "", count: 10, need: "any" },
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
    { id: "replies", label: "Replies", soon: true },
    { id: "businesses", label: "Businesses" },
    { id: "ideas", label: "Ideas library" },
    { id: "freecheck", label: "Free check", soon: true },
    { id: "reports", label: "Reports", soon: true },
    { id: "settings", label: "Settings" },
    { id: "feedback", label: "Feedback", soon: true },
    { id: "mypage", label: "My page", ownerOnly: true },
  ];

  var SOON_TEXT = {
    replies: "When a business replies, the reply will come here. The AI will craft an answer, and you will approve, edit or reject it before anything is sent back.",
    freecheck: "A free one-page check for one business will be made here. A person reviews it before it goes out.",
    reports: "What was sent, who replied, and which ideas work best will be shown here.",
    feedback: "Tell the owner what you liked, what confused you, what is broken, and what is missing. This page comes in a later step.",
  };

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
                            api("/api/businesses"), api("/api/ideas")])
          .then(function (results) {
            state.team = results[0].team || [];
            state.gmails = results[1].gmail_accounts || [];
            state.gmailSetup = !!results[1].gmail_setup;
            state.businesses = results[2].businesses || [];
            state.runs = results[2].runs || [];
            state.ideasData = results[3];
          });
      }
      state.settings = null; state.team = []; state.gmails = [];
      state.businesses = []; state.runs = []; state.ideasData = null;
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

  // ----------------------------------------------------------
  // Approved shell + pages
  // ----------------------------------------------------------

  function navHtml() {
    var items = PAGES.filter(function (p) {
      return !p.ownerOnly || isOwner();
    }).map(function (p) {
      return '<button class="nav-btn' + (state.page === p.id ? " active" : "") +
        '" data-action="nav" data-page="' + p.id + '">' + esc(p.label) +
        (p.soon ? '<span class="soon">soon</span>' : "") + "</button>";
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
    var approved = state.team.filter(function (m) { return m.status === "approved"; }).length;
    var pending = state.team.filter(function (m) { return m.status === "pending"; }).length;
    var connected = state.gmails.filter(function (g) { return g.status === "connected"; });
    var myDrafts = state.businesses.filter(function (b) {
      return b.draft && b.draft.mine && b.draft.status === "draft";
    }).length;
    var ready = state.businesses.filter(function (b) {
      return b.draft && b.draft.status === "approved";
    }).length;
    var nextStep = connected.length === 0
      ? "<strong>Next step:</strong> connect your first Gmail on the <strong>Gmail accounts</strong> page. You sign in on Google's own page."
      : connected.every(function (g) { return !g.last_test_at; })
        ? "<strong>Next step:</strong> send yourself a test email from the <strong>Gmail accounts</strong> page, so you can see the connection works."
        : myDrafts > 0
          ? "<strong>Next step:</strong> review your " + myDrafts +
            " draft message(s) on the <strong>Businesses</strong> page. Tick still open, independent, right person, then approve."
          : state.businesses.length === 0
            ? "<strong>Next step:</strong> pick a niche and a city on the <strong>Businesses</strong> page and start research."
            : "<strong>Next step:</strong> research more businesses, or wait for the sending step. " +
              ready + " message(s) are approved and ready.";

    return "<h1>Hello, " + esc(firstName()) + "</h1>" +
      statusBadges() +
      '<section class="card"><h2>Your next step</h2><p>' + nextStep + "</p>" +
      '<div class="btn-row"><button class="btn small-btn" data-action="nav" data-page="starthere">Open Start here</button></div></section>' +
      '<div class="grid">' +
        '<section class="card"><div class="stat">' + approved + '</div><p class="muted">approved team members (of 9)</p></section>' +
        '<section class="card"><div class="stat">' + connected.length + ' / 10</div><p class="muted">your connected Gmails</p></section>' +
        '<section class="card"><div class="stat">' + state.businesses.length + '</div><p class="muted">businesses researched by the team</p>' +
        '<div class="btn-row"><button class="btn small-btn" data-action="nav" data-page="businesses">Open Businesses</button></div></section>' +
        (isOwner()
          ? '<section class="card"><div class="stat">' + pending + '</div><p class="muted">people waiting for your approval</p>' +
            (pending ? '<div class="btn-row"><button class="btn small-btn" data-action="nav" data-page="team">Review on Team page</button></div>' : "") +
            "</section>"
          : "") +
      "</div>" +
      '<section class="card"><h2>How Resultora works</h2>' +
      "<p>Pick a niche &rarr; find businesses in that niche &rarr; research each business &rarr; " +
      "the niche AI writes a unique message from that business's own problem &rarr; you approve it &rarr; " +
      "follow-ups and replies warm up the lead.</p>" +
      '<p class="muted">Conversation comes first, never a sales pitch. A person approves every email and every reply.</p></section>';
  }

  function pageStartHere() {
    var connected = state.gmails.filter(function (g) { return g.status === "connected"; });
    var tested = connected.some(function (g) { return !!g.last_test_at; });
    var steps = [
      ["Connect a Gmail", "Connect one of your own Gmails. Only you can see or use it. You can connect up to 10.",
       connected.length ? ["Done", "green"] : ["Do this now", "amber"]],
      ["Send yourself a test email", "Resultora sends a test email from your Gmail to that same Gmail, so you can see it works.",
       tested ? ["Done", "green"] : connected.length ? ["Do this now", "amber"] : ["After step 1", ""]],
      ["Reply to it", "Reply to the test email from your inbox.", ["Coming soon", ""]],
      ["See the reply in Resultora", "Your reply appears here, and the AI drafts an answer for your approval.", ["Coming soon", ""]],
      ["Start outreach", "Pick a niche and city on the Businesses page, check each draft, tick still open / independent / right person, and approve. Sending comes in the next step.",
       state.businesses.length ? ["Done", "green"] : ["Do this now", "amber"]],
    ];
    return "<h1>Start here</h1>" +
      '<p class="muted">Five small steps. Do them in order.</p>' +
      steps.map(function (s, i) {
        return '<section class="card"><div class="row" style="border:0;padding:0">' +
          '<span class="step-num">' + (i + 1) + "</span>" +
          '<div style="flex:1;min-width:220px"><h3>' + esc(s[0]) + "</h3>" +
          '<p class="muted">' + esc(s[1]) + "</p>" +
          (i < 2 && s[2][0] !== "Done"
            ? '<div class="btn-row"><button class="btn small-btn" data-action="nav" data-page="gmails">Open Gmail accounts</button></div>'
            : i === 4 && s[2][0] !== "Done"
              ? '<div class="btn-row"><button class="btn small-btn" data-action="nav" data-page="businesses">Open Businesses</button></div>'
              : "") +
          "</div>" +
          '<span class="badge ' + s[2][1] + '">' + esc(s[2][0]) + "</span>" +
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
        '<span class="badge">sent today ' + (g.sent_today || 0) + " / " + g.daily_limit + "</span> " +
        (g.warmup_enabled
          ? '<span class="badge amber">warm-up day ' + g.warmup_day + " of 21</span>"
          : '<span class="badge">no warm-up</span>') +
        (details.length
          ? '<br><span class="muted small">' + esc(details.join(" · ")) + "</span>" : "") +
        (isConnected
          ? '<div class="btn-row" style="margin-top:10px">' +
            '<button class="btn small-btn" data-action="gmail-test" data-id="' + g.id + '"' +
              (busy || paused ? " disabled" : "") + ">" +
              (busy ? "Sending…" : "Send test to myself") + "</button>" +
            '<button class="btn small-btn danger" data-action="gmail-disconnect" data-id="' + g.id + '"' +
              (busy ? " disabled" : "") + ">Disconnect</button></div>"
          : "") +
        '</div><div><label class="small" for="limit-' + g.id + '">Daily limit</label>' +
        '<select id="limit-' + g.id + '" data-gmail-limit="' + g.id + '">' +
        limitOptions + "</select></div></div>";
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
      "It works even while Real sending is Off, and no business receives anything.</p></section>";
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
      '<p class="muted">' + state.team.length + " of 9 seats used. " +
      "New people see nothing until the owner approves them.</p>";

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
      "The list itself is already protected on the server; it will fill up when outreach starts.</p></section>";
    return html;
  }

  function pageSettings() {
    var s = state.settings || {};
    return "<h1>Settings</h1>" +
      '<section class="card"><h2>Your account</h2>' +
      '<form id="name-form"><label for="my-name">Your name</label>' +
      '<input id="my-name" name="name" value="' + esc(state.profile.name) + '" required>' +
      '<p class="muted small">Email: ' + esc(state.profile.email) +
      " &middot; Role: " + esc(state.profile.role) + "</p>" +
      '<button class="btn" type="submit">Save name</button></form></section>' +
      '<section class="card"><h2>Business details</h2>' +
      "<p><strong>" + esc(s.business_name || "Resultora") + "</strong></p>" +
      '<p class="muted">' + esc(s.business_address || "No business address saved yet.") + "</p>" +
      '<p class="muted small">The business name and real address go at the end of every email. ' +
      (isOwner() ? "You can change them on My page." : "Only the owner can change them.") + "</p></section>" +
      '<section class="card"><h2>Coming in later steps</h2>' +
      '<p class="muted">The AI\'s approved answers, the services list, and real proof will live here.</p></section>';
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

    return "<h1>My page</h1>" +
      '<p class="muted">Owner only. These switches are saved on the server and apply to the whole team.</p>' +
      '<section class="card">' +
        switchHtml("real-sending", "Real sending: " + (s.real_sending ? "On" : "Off"),
          "Off means no real email can go to a business. Sending is not built yet, so even On sends nothing in this step — but the switch will stay as you leave it.",
          !!s.real_sending) +
        "<hr style='border-color:var(--border)'>" +
        switchHtml("paused", "Pause everyone",
          "Stops all outreach for the whole team until you turn it off.",
          !!s.paused) +
      "</section>" +
      '<section class="card"><h2>Business name and address</h2>' +
      '<form id="business-form">' +
      '<label for="business-name">Business name</label>' +
      '<input id="business-name" name="business_name" value="' + esc(s.business_name || "") + '" required>' +
      '<label for="business-address">Real business address</label>' +
      '<input id="business-address" name="business_address" value="' + esc(s.business_address || "") + '" placeholder="Street, city, country">' +
      '<p class="muted small">These go at the end of every email, with the opt-out line.</p>' +
      '<button class="btn" type="submit">Save</button></form></section>' +
      '<section class="card"><h2>Team numbers</h2>' +
      '<div class="grid">' +
      '<div><div class="stat">' + counts.approved + '</div><p class="muted">approved</p></div>' +
      '<div><div class="stat">' + counts.pending + '</div><p class="muted">waiting</p></div>' +
      '<div><div class="stat">' + counts.rejected + '</div><p class="muted">rejected</p></div>' +
      "</div>" +
      '<p class="muted small">Each member\'s sent / reply numbers and all feedback will appear here in later steps.</p></section>';
  }


  // ----------------------------------------------------------
  // Step 4: Businesses (research + approval queue) and Ideas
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
      (run.batch_note ? '<p class="muted">' + esc(run.batch_note) + "</p>" : "") +
      (run.error ? '<p class="muted">' + esc(run.error) + "</p>" : "") +
      "</section>";
  }

  function businessCard(b) {
    var labelBadge = b.label === "True detail"
      ? '<span class="badge green">True detail</span>'
      : '<span class="badge amber">General</span>';
    var draft = b.draft;
    var draftHtml = "";
    if (draft && draft.mine) {
      var statusBadge = draft.status === "approved"
        ? '<span class="badge green">Ready to send (sending step next)</span>'
        : draft.status === "rejected"
          ? '<span class="badge red">Rejected</span>'
          : '<span class="badge">Draft — needs your approval</span>';
      draftHtml =
        '<hr style="border-color:var(--border)">' +
        "<h3>Your draft message</h3><p>" + statusBadge + "</p>" +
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
        '<p class="muted small">Approving does not send anything yet. ' +
        "Approved messages wait for the sending step.</p>";
    } else if (draft) {
      draftHtml = '<hr style="border-color:var(--border)">' +
        '<p class="muted">Draft held by ' + esc(draft.owner_name || "a team member") +
        " (" + esc(draft.status) + "). Only they can edit or approve it, " +
        "so two people never email the same business.</p>";
    }

    return '<section class="card">' +
      "<h2>" + esc(b.name) + "</h2>" +
      "<p>" + labelBadge +
      ' <span class="badge">score ' + b.score + "</span>" +
      (b.check_first ? ' <span class="badge red">Check first</span>' : "") +
      ' <span class="badge">' + esc(b.niche) + "</span>" +
      ' <span class="badge">source: ' + esc(b.source) + "</span></p>" +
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

    return "<h1>Businesses</h1>" +
      '<p class="muted">Pick a niche and a city. Resultora finds real businesses, ' +
      "checks each one's own website, proves one real problem where it can, and writes " +
      "a unique draft for your approval. Nothing is sent in this step.</p>" +
      '<div class="notice warn" role="status"><strong>Where businesses come from:</strong> ' +
      "free open data from <strong>OpenStreetMap</strong> for now. Overture Maps is the next " +
      "pipeline step. We never copy lists from Google Maps, Yelp, LinkedIn or Facebook, " +
      "and we never guess an email.</div>" +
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
      '<button class="btn" type="submit" ' + (state.busyResearch ? "disabled" : "") + ">" +
      (state.busyResearch
        ? "Researching… checking each website, please wait"
        : "Start research") + "</button>" +
      "</form></section>" +
      runSummaryHtml(state.runs[0]) +
      "<h2>Businesses found (" + sorted.length + ")</h2>" +
      (sorted.length
        ? sorted.map(businessCard).join("")
        : '<section class="card"><p class="muted">No businesses yet. ' +
          "Start research above and they will appear here with a draft message each.</p></section>");
  }

  function pageIdeas() {
    var data = state.ideasData || { ideas: [], niche_count: 53 };
    var cards = data.ideas.map(function (idea) {
      return '<section class="card">' +
        "<h2>" + esc(idea.title) + "</h2>" +
        '<p><span class="badge amber">Still testing</span> ' +
        '<span class="badge">' +
        (idea.niches === "booking"
          ? "Niches where booking matters"
          : "All " + data.niche_count + " niches") + "</span></p>" +
        "<p><strong>Sign to look for:</strong> " + esc(idea.sign) + "</p>" +
        "<p><strong>What it may cost them:</strong> " + esc(idea.cost) + "</p>" +
        "<p><strong>Service that helps:</strong> " + esc(idea.service) + "</p>" +
        "<p><strong>One first question:</strong> " + esc(idea.question) + "</p>" +
        "</section>";
    }).join("");
    return "<h1>Ideas library</h1>" +
      '<p class="muted">One idea per business. A proven problem (“True detail”) always ' +
      "comes before a general question. Every idea is <strong>Still testing</strong> until " +
      "about 300 real emails show which ideas get interested replies.</p>" + cards;
  }

  function pageSoon(id) {
    var page = PAGES.filter(function (p) { return p.id === id; })[0];
    return "<h1>" + esc(page ? page.label : "Coming soon") + "</h1>" +
      '<section class="card"><span class="badge amber">Coming in a later step</span>' +
      "<p style='margin-top:14px'>" + esc(SOON_TEXT[id] || "") + "</p>" +
      '<p class="muted">Accounts come first, so the team can log in safely before any outreach exists.</p></section>';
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
      case "settings": body = pageSettings(); break;
      case "mypage": body = isOwner() ? pageMyPage() : pageDashboard(); break;
      default: body = pageSoon(state.page);
    }
    app.innerHTML = '<div class="shell">' + navHtml() +
      '<main class="main">' + messageHtml() + body + "</main></div>";
  }

  function render() {
    if (!state.profile) { renderAuth(); return; }
    if (state.profile.status === "pending") { renderPending(); return; }
    if (state.profile.status === "rejected") { renderRejected(); return; }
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
      };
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
        },
      }).then(function (data) {
        state.busyResearch = false;
        state.businesses = data.businesses || [];
        state.runs = data.runs || [];
        setMessage("good",
          "Research done: found " + data.run.found_count +
          ", kept " + data.run.kept_count +
          ", left out " + data.run.excluded_count +
          ". Review each draft below — nothing has been sent.");
        render();
      }).catch(function (error) {
        state.busyResearch = false;
        setMessage("error", friendlyError(error));
        render();
      });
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
      if (window.confirm("Remove this person completely? This frees one of the 9 seats.")) {
        api("/api/team/" + encodeURIComponent(el.getAttribute("data-id")) + "/remove",
            { method: "POST" })
          .then(function () {
            setMessage("good", "Person removed. The seat is free.");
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
          ? (data.message || "Approved. Ready to send (sending step next).")
          : action === "draft-reject" ? "Draft rejected." : "Draft saved.");
        render();
      }).catch(function (error) {
        setMessage("error", friendlyError(error));
        render();
      });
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
        "Turn Real sending ON?\n\nSending is not built yet, so nothing will be sent in this step. " +
        "But the switch will stay ON when sending arrives. Only turn it on when you are ready.")) {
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
    if (connectedEmail) {
      setMessage("good", connectedEmail + " is connected. " +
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
