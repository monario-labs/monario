"use strict";

const languageSelect = document.getElementById("language-select");
languageSelect.addEventListener("change", () => {
  const url = new URL(languageSelect.value, window.location.origin);
  url.hash = window.location.hash;
  window.location.assign(url);
});
