(function () {
  var hash = window.location.hash;
  if (!hash || hash.length < 2) {
    return;
  }
  var token = "";
  try {
    token = decodeURIComponent(hash.slice(1)).trim();
  } catch (_) {
    return;
  }
  if (window.history && window.history.replaceState) {
    try {
      window.history.replaceState(null, "", window.location.pathname);
    } catch (_) {}
  }
  var input = document.getElementById("redeem-token");
  var form = document.getElementById("redeem-form");
  if (input && form && token) {
    input.value = token;
    form.submit();
  }
})();
