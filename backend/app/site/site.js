(function () {
  "use strict";
  document.querySelectorAll("[data-year]").forEach(function (e) { e.textContent = new Date().getFullYear(); });
  fetch("/api/v1/public/site-config").then(function (r) { return r.ok ? r.json() : null; }).then(function (cfg) {
    if (!cfg) return;
    if (!cfg.download_available) {
      document.querySelectorAll("[data-download]").forEach(function (a) { a.setAttribute("aria-disabled", "true"); });
      document.querySelectorAll("[data-download-note]").forEach(function (e) { e.textContent = "The installer is being prepared. Please check back soon."; });
    }
    var co = cfg.checkout;
    var buy = document.querySelectorAll("[data-buy]");
    if (!co || co.provider !== "paddle") {
      // Manual sales: buying means emailing the seller, who sends a licence key from the admin console.
      var mail = cfg.support_email ? "mailto:" + cfg.support_email + "?subject=" +
        encodeURIComponent("Buy a " + cfg.product_name + " licence") : null;
      document.querySelectorAll("[data-buy-note]").forEach(function (e) {
        e.textContent = mail ? "Email us at " + cfg.support_email + " and we'll send payment details and your licence key."
          : "Buying online is coming soon.";
      });
      buy.forEach(function (b) {
        if (mail) b.setAttribute("href", mail);
        else if (b.closest(".price")) b.setAttribute("aria-disabled", "true");
      });
      return;
    }
    var s = document.createElement("script");
    s.src = "https://cdn.paddle.com/paddle/v2/paddle.js";
    s.onload = function () {
      if (co.environment === "sandbox") window.Paddle.Environment.set("sandbox");
      window.Paddle.Initialize({ token: co.client_token });
      buy.forEach(function (b) {
        b.addEventListener("click", function (ev) {
          ev.preventDefault();
          window.Paddle.Checkout.open({
            items: [{ priceId: co.price_id, quantity: 1 }],
            settings: { displayMode: "overlay", theme: "dark", successUrl: location.origin + "/thanks" }
          });
        });
      });
    };
    document.head.appendChild(s);
  }).catch(function () {});
})();
