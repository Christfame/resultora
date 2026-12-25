// ============================================================
// Resultora — Step 2: real accounts
// Sign up / log in, owner approval, team list, own Gmails list,
// owner switches. Research, Gmail sign-in and sending come in
// later steps. Nothing here can email a real business.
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
    { id: "businesses", label: "Businesses", soon: true },
    { id: "ideas", label: "Ideas library", soon: true },
    { id: "freecheck", label: "Free check", soon: true },
    { id: "reports", label: "Reports", soon: true },
    { id: "settings", label: "Settings" },
    { id: "feedback", label: "Feedback", soon: true },
    { id: "mypage", label: "My page", ownerOnly: true },
  ];

  var SOON_TEXT = {
    replies: "When a business replies, the reply will come here. The AI will craft an answer, and you will approve, edit or reject it before anything is sent back.",
    businesses: "Every business you contact will be listed here with its stage: contacted, talking, or client.",
    ideas: "The ideas for all 53 niches will live here. Each idea has a sign to look for, what it may cost the business, the service that helps, and one first question.",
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
      if (state.profile && state.profile.status === "approved") {
        return Promise.all([api("/api/team"), api("/api/gmail-accounts")])
          .then(function (results) {
            state.team = results[0].team || [];
            state.gmails = results[1].gmail_accounts || [];
          });
      }
      state.settings = null; state.team = []; state.gmails = [];
      return null;
    }).then(render).catch(function (error) {
      // Not logged in yet is normal, not an error to shout about.
      if (/log in first/i.test(error.message)) {
        state.profile = null; state.settings = null;
        state.team = []; state.gmails = [];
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
      "</p>"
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
    var nextStep = state.gmails.length === 0
      ? "<strong>Next step:</strong> connect your first Gmail. That comes in the next step of the build — see <strong>Start here</strong>."
      : "<strong>Next step:</strong> pick a niche and start research. That comes in a later step of the build.";

    return "<h1>Hello, " + esc(firstName()) + "</h1>" +
      statusBadges() +
      '<section class="card"><h2>Your next step</h2><p>' + nextStep + "</p>" +
      '<div class="btn-row"><button class="btn small-btn" data-action="nav" data-page="starthere">Open Start here</button></div></section>' +
      '<div class="grid">' +
        '<section class="card"><div class="stat">' + approved + '</div><p class="muted">approved team members (of 9)</p></section>' +
        '<section class="card"><div class="stat">' + state.gmails.length + ' / 10</div><p class="muted">your connected Gmails</p></section>' +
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
    var steps = [
      ["Connect a Gmail", "Connect one of your own Gmails. Only you can see or use it. You can connect up to 10.", "Next step of the build"],
      ["Send yourself a test email", "Resultora sends a test email to you, from your Gmail.", "Coming soon"],
      ["Reply to it", "Reply to the test email from your inbox.", "Coming soon"],
      ["See the reply in Resultora", "Your reply appears here, and the AI drafts an answer for your approval.", "Coming soon"],
      ["Start outreach", "Pick a niche, choose which Gmail sends, approve each message, and warm up leads.", "Coming soon"],
    ];
    return "<h1>Start here</h1>" +
      '<p class="muted">Five small steps. Do them in order.</p>' +
      steps.map(function (s, i) {
        return '<section class="card"><div class="row" style="border:0;padding:0">' +
          '<span class="step-num">' + (i + 1) + "</span>" +
          '<div style="flex:1;min-width:220px"><h3>' + esc(s[0]) + "</h3>" +
          '<p class="muted">' + esc(s[1]) + "</p></div>" +
          '<span class="badge amber">' + esc(s[2]) + "</span>" +
          "</div></section>";
      }).join("");
  }

  function pageGmails() {
    var rows = state.gmails.map(function (g) {
      var limitOptions = [5, 10, 20, 30, 50, 75, 100].map(function (n) {
        return '<option value="' + n + '"' +
          (g.daily_limit === n ? " selected" : "") + ">" + n + " a day</option>";
      }).join("");
      if ([5, 10, 20, 30, 50, 75, 100].indexOf(g.daily_limit) === -1) {
        limitOptions = '<option value="' + g.daily_limit + '" selected>' +
          g.daily_limit + " a day</option>" + limitOptions;
      }
      return '<div class="row"><div style="min-width:220px;flex:1">' +
        "<strong>" + esc(g.email) + "</strong><br>" +
        '<span class="badge">' + esc(g.status.replace("_", " ")) + "</span> " +
        (g.warmup_enabled
          ? '<span class="badge amber">warm-up day ' + g.warmup_day + " of 21</span>"
          : '<span class="badge">no warm-up</span>') +
        '</div><div><label class="small" for="limit-' + g.id + '">Daily limit</label>' +
        '<select id="limit-' + g.id + '" data-gmail-limit="' + g.id + '">' +
        limitOptions + "</select></div></div>";
    }).join("");

    return "<h1>Gmail accounts</h1>" +
      '<p class="muted">Your own Gmails, up to 10. Nobody else on the team can see or use them — ' +
      "not even the owner. That rule is enforced on the server.</p>" +
      '<section class="card"><h2>Your Gmails (' + state.gmails.length + " of 10)</h2>" +
      (state.gmails.length
        ? rows
        : '<p class="muted">No Gmails connected yet.</p>') +
      '<button class="btn" disabled>Connect a Gmail — next step</button>' +
      '<p class="muted small">You will sign in on Google\'s own page. Resultora never sees your Gmail password. ' +
      "When you start outreach, you will choose which Gmail sends it.</p></section>";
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

  refresh();
})();
