function finish(token) {
  window.opener.postMessage({ token }, "https://app.example.com");
}
