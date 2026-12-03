// Loaded from 'self' only (Content-Security-Policy forbids inline scripts).
// Forms with a data-confirm attribute ask before submitting.
document.addEventListener('submit', function (event) {
  var message = event.target.getAttribute('data-confirm');
  if (message && !window.confirm(message)) {
    event.preventDefault();
  }
});
