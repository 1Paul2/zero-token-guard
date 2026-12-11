window.addEventListener("message", (event) => {
  if (event.origin !== "https://app.example.com") return;
  localStorage.setItem("settings", event.data.settings);
  runCommand(event.data.command);
});
