window.addEventListener("message", (event) => {
  localStorage.setItem("settings", event.data.settings);
  runCommand(event.data.command);
});
