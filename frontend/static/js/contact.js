/* Contact form submission handler for TRUSTLENS */

document.addEventListener("DOMContentLoaded", () => {
  const { showToast } = window.TrustLens;

  const contactForm = document.getElementById("contactForm");
  const feedbackEl = document.getElementById("contactFeedback");
  const submitBtn = document.getElementById("contactSubmitBtn");

  if (!contactForm) return;

  function showFeedback(message, isSuccess) {
    feedbackEl.textContent = message;
    feedbackEl.classList.remove("hidden", "success", "error");
    feedbackEl.classList.add(isSuccess ? "success" : "error");
  }

  contactForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    feedbackEl.classList.add("hidden");

    const payload = {
      name: document.getElementById("contactName").value.trim(),
      email: document.getElementById("contactEmail").value.trim(),
      category: document.getElementById("contactCategory").value,
      subject: document.getElementById("contactSubject").value.trim(),
      message: document.getElementById("contactMessage").value.trim(),
    };

    if (payload.name.length < 2) {
      showFeedback("Please enter your full name (at least 2 characters).", false);
      return;
    }
    if (!payload.email.includes("@")) {
      showFeedback("Please enter a valid email address.", false);
      return;
    }
    if (payload.subject.length < 3) {
      showFeedback("Please provide a brief subject (at least 3 characters).", false);
      return;
    }
    if (payload.message.length < 10) {
      showFeedback("Please enter a message of at least 10 characters.", false);
      return;
    }

    submitBtn.disabled = true;
    submitBtn.textContent = "Sending...";

    try {
      const resp = await fetch("/api/contact", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      const data = await resp.json();

      if (!resp.ok) {
        showFeedback(data.error || "Unable to submit your message.", false);
        return;
      }

      showFeedback(data.message || "Message sent successfully.", true);
      contactForm.reset();
      showToast("Contact message saved.");
    } catch (err) {
      showFeedback("Network error while sending message. Please try again.", false);
    } finally {
      submitBtn.disabled = false;
      submitBtn.textContent = "Send Message";
    }
  });
});
