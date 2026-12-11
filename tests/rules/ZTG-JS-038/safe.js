function resize() {
  window.parent.postMessage({ height: document.body.scrollHeight }, "https://app.example.com");
}
