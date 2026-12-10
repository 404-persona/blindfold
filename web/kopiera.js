// Copy buttons for the commands on the install page. The buttons are hidden
// in the HTML and shown only here, so a browser without JavaScript or without
// the clipboard API shows the plain command and no button that does nothing.
// Nothing is sent anywhere: the text goes to the clipboard only.

if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
  for (const button of document.querySelectorAll(".kommando button.kopiera")) {
    const code = button.parentElement.querySelector("code");
    if (!code) continue;
    const label = button.textContent;
    button.hidden = false;
    button.addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(code.textContent);
        button.textContent = button.dataset.klar || label;
        setTimeout(() => { button.textContent = label; }, 2000);
      } catch {
        // No permission: the command is still there to select by hand.
      }
    });
  }
}
