// Runs before the first paint so the chosen theme does not flash. "auto" follows the system.
document.documentElement.dataset.theme = localStorage.getItem("argos-theme") || "auto";
