// ============================================================
// Resultora — Step 2: real accounts
// Sign up / log in, owner approval, team list, own Gmails list,
// owner switches. Research, Gmail sign-in and sending come in
// later steps. Nothing here can email a real business.
//
// All safety rules are enforced in the database (see
// ../supabase-setup.sql). This file only shows what the
// database allows this person to see.
// ============================================================
(function () {
  "use strict";

  var CONFIG = window.RESULTORA_CONFIG || {};
  var SUPABASE_URL = String(CONFIG.SUPABASE_URL || "").trim();
  var SUPABASE_ANON_KEY = String(CONFIG.SUPABASE_ANON_KEY || "").trim();
  var configured =
    /^https:\/\/.+\.supabase\.co$/.test(SUPABASE_URL) &&
    SUPABASE_ANON_KEY.length > 20 &&
    SUPABASE_ANON_KEY.indexOf("PASTE_") !== 0;

  var sb = null;
  if (configured && window.supabase && window.supabase.createClient) {
    sb = window.supabase.createClient(SUPABASE_URL, SUPABASE_ANON_KEY);
  }

  var state = {
    user: null,        // Supabase auth user
    profile: null,     // own row from profiles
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
    var msg = (error && error.message) || String(error || "Something went wrong.");
    if (/invalid login credentials/i.test(msg)) {
      return "That email and password do not match. Please check and try again.";
    }
    if (/already registered|already exists/i.test(msg)) {
      return "An account with this email already exists. Please log in instead.";
    }
    if (/email not confirmed/i.test(msg)) {
      return "Please confirm your email first, then log in. (Owner: you can turn off email confirmation in Supabase Auth settings.)";
    }
    if (/team is full/i.test(msg)) {
      return "The Resultora team is full: 9 people maximum. Please ask the owner.";
    }
    if (/password/i.test(msg) && /short|least/i.test(msg)) {
      return "Please use a longer password (at least 8 characters).";
    }
    return msg;
  }

  // ----------------------------------------------------------
  // Data loading
  // ----------------------------------------------------------

  function loadProfile() {
    return sb.from("profiles").select("*").eq("id", state.user.id).maybeSingle()
      .then(function (res) {
        if (res.error) throw res.error;
        state.profile = res.data || null;
      });
  }

  function loadApprovedData() {
    return Promise.all([
      sb.from("team_settings").select("*").eq("id", 1).maybeSingle(),
      sb.from("profiles").select("id,name,email,role,status,created_at")
        .order("created_at", { ascending: true }),
      sb.from("gmail_accounts").select("*")
        .order("created_at", { ascending: true }),
    ]).then(function (results) {
      results.forEach(function (res) { if (res.error) throw res.error; });
      state.settings = results[0].data || null;
      state.team = results[1].data || [];
      state.gmails = results[2].data || [];
    });
  }

  function refresh() {
    if (!state.user) { render(); return Promise.resolve(); }
    return loadProfile()
      .then(function () {
        if (state.profile && state.profile.status === "approved") {
          return loadApprovedData();
        }
        state.settings = null; state.team = []; state.gmails = [];
        return null;
      })
      .then(render)
      .catch(function (error) {
        setMessage("error", friendlyError(error));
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

  function renderSetupNeeded() {
    centerCard(
      "<h1>Setup needed</h1>" +
      '<p class="muted">Resultora is not connected to its database yet, so nobody can log in.</p>' +
      "<p>Owner, please:</p>" +
      "<p>1. Create a free Supabase project named <code>resultora</code>.</p>" +
      "<p>2. Run <code>supabase-setup.sql</code> in the SQL Editor.</p>" +
      "<p>3. Paste the Project URL and anon public key into <code>public/config.js</code>.</p>" +
      "<p>4. Deploy again, then create <strong>your owner account first</strong> before you share the team link.</p>"
    );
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

  function renderNoProfile() {
    centerCard(
      "<h1>Account not ready</h1>" +
      '<p class="muted">You are logged in, but Resultora has no team profile for this account. ' +
      "This can happen if the database setup was not run before sign-up, or if the owner removed you.</p>" +
      '<p class="muted">Owner: run <code>supabase-setup.sql</code> in Supabase, then check again.</p>' +
      '<div class="btn-row">' +
        '<button class="btn" data-action="refresh">Check again</button>' +
        '<button class="btn secondary" data-action="logout">Log out</button>' +
      "</div>"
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
      "not even the owner. That rule is enforced in the database.</p>" +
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
      "The list itself is already protected in the database; it will fill up when outreach starts.</p></section>";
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
      '<p class="muted">Owner only. These switches are saved in the database and apply to the whole team.</p>' +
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
    if (!configured || !sb) { renderSetupNeeded(); return; }
    if (!state.user) { renderAuth(); return; }
    if (!state.profile) { renderNoProfile(); return; }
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
    state.busy = true; setMessage(null); render();

    var request;
    if (state.authMode === "signup") {
      var name = form.name.value.trim();
      if (!name) {
        state.busy = false;
        setMessage("warn", "Please write your name.");
        render(); return;
      }
      if (password.length < 8) {
        state.busy = false;
        setMessage("warn", "Please use a password with at least 8 characters.");
        render(); return;
      }
      request = sb.auth.signUp({
        email: email,
        password: password,
        options: {
          data: { name: name },
          emailRedirectTo: teamLink(),
        },
      });
    } else {
      request = sb.auth.signInWithPassword({ email: email, password: password });
    }

    request.then(function (res) {
      state.busy = false;
      if (res.error) {
        setMessage("error", friendlyError(res.error));
        render(); return;
      }
      if (state.authMode === "signup" && !res.data.session) {
        setMessage("good",
          "Account made. Please confirm your email, then log in. The owner must still approve you.");
        state.authMode = "login";
        render(); return;
      }
      // onAuthStateChange loads the profile and re-renders.
    }).catch(function (error) {
      state.busy = false;
      setMessage("error", friendlyError(error));
      render();
    });
  }

  function updateProfileStatus(id, status) {
    sb.from("profiles").update({ status: status }).eq("id", id)
      .then(function (res) {
        if (res.error) throw res.error;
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
    sb.from("team_settings").update(patch).eq("id", 1)
      .then(function (res) {
        if (res.error) throw res.error;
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
      sb.from("profiles").update({ name: form.name.value.trim() })
        .eq("id", state.profile.id)
        .then(function (res) {
          if (res.error) throw res.error;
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
      sb.auth.signOut().then(function () {
        state.user = null; state.profile = null;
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
        sb.from("profiles").delete().eq("id", el.getAttribute("data-id"))
          .then(function (res) {
            if (res.error) throw res.error;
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
      sb.from("gmail_accounts")
        .update({ daily_limit: parseInt(el.value, 10) })
        .eq("id", gmailId)
        .then(function (res) {
          if (res.error) throw res.error;
          setMessage("good", "Daily limit saved.");
          return refresh();
        })
        .catch(function (error) { setMessage("error", friendlyError(error)); render(); });
    }
  });

  // ----------------------------------------------------------
  // Start
  // ----------------------------------------------------------

  if (!configured || !sb) {
    render();
  } else {
    sb.auth.getSession().then(function (res) {
      state.user = (res.data.session && res.data.session.user) || null;
      if (state.user) return refresh();
      render();
      return null;
    }).catch(function (error) {
      setMessage("error", friendlyError(error));
      render();
    });

    sb.auth.onAuthStateChange(function (event, session) {
      var newUser = (session && session.user) || null;
      var sameUser = state.user && newUser && state.user.id === newUser.id;
      state.user = newUser;
      if (!newUser) {
        state.profile = null; state.settings = null;
        state.team = []; state.gmails = [];
        render();
        return;
      }
      if (event === "TOKEN_REFRESHED" && sameUser && state.profile) return;
      // Defer: calling Supabase inside this callback can deadlock.
      setTimeout(refresh, 0);
    });
  }
})();
