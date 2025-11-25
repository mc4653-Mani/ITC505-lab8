// Lab 8 - Input Validation & Basic XSS Protection
// NOTE: This is client-side only. Real apps also need server-side validation.

// Simple helper: trim whitespace safely
function trimValue(value) {
  return value ? value.trim() : "";
}

// Basic sanitizer: remove obvious XSS characters (<, >, ", ', /, ;)
function sanitizeInput(value) {
  if (!value) return "";
  return value
    .replace(/</g, "")
    .replace(/>/g, "")
    .replace(/"/g, "")
    .replace(/'/g, "")
    .replace(/\//g, "")
    .replace(/;/g, "");
}

// Additional encoding for safe display if you want (here we just strip dangerous chars)
// For stronger defense, you could HTML-encode instead of delete characters.

// Name validation: letters, spaces, hyphen, apostrophe only
const namePattern = /^[A-Za-z'\- ]+$/;

// Very simple email regex for assignment (not perfect, but OK for a lab)
const emailPattern = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

// Hook up event listeners after DOM is loaded
document.addEventListener("DOMContentLoaded", function () {
  const form = document.getElementById("secureForm");
  const summary = document.getElementById("safeSummary");
  const lastUpdatedSpan = document.getElementById("lastUpdated");

  if (lastUpdatedSpan) {
    lastUpdatedSpan.textContent = document.lastModified;
  }

  if (!form) return;

  form.addEventListener("submit", function (event) {
    event.preventDefault(); // prevent page reload

    // Clear previous errors
    clearErrors();

    // Read and trim values
    const rawFirstName = trimValue(document.getElementById("firstName").value);
    const rawLastName = trimValue(document.getElementById("lastName").value);
    const rawEmail = trimValue(document.getElementById("email").value);
    const rawPassword = document.getElementById("password").value;
    const rawConfirmPassword = document.getElementById("confirmPassword").value;

    let hasError = false;

    // --- Validation rules required by the lab ---

    // 1. Empty fields
    if (!rawFirstName) {
      setError("firstNameError", "First name is required.");
      hasError = true;
    }
    if (!rawLastName) {
      setError("lastNameError", "Last name is required.");
      hasError = true;
    }
    if (!rawEmail) {
      setError("emailError", "Email address is required.");
      hasError = true;
    }
    if (!rawPassword) {
      setError("passwordError", "Password is required.");
      hasError = true;
    }
    if (!rawConfirmPassword) {
      setError("confirmPasswordError", "Please confirm your password.");
      hasError = true;
    }

    // Early exit if some are empty
    if (hasError) {
      summary.textContent =
        "Please fix the highlighted errors before we can create a safe preview.";
      return;
    }

    // 2. Email validity
    if (!emailPattern.test(rawEmail)) {
      setError("emailError", "Please enter a valid email address (e.g., name@example.com).");
      hasError = true;
    }

    // 3. Password match
    if (rawPassword !== rawConfirmPassword) {
      setError("confirmPasswordError", "Passwords do not match.");
      hasError = true;
    }

    // Extra: password length rule (optional, but improves security)
    if (rawPassword.length < 8) {
      setError("passwordError", "Password must be at least 8 characters long.");
      hasError = true;
    }

    // 4. Name pattern (also helps against XSS and weird inputs)
    if (rawFirstName && !namePattern.test(rawFirstName)) {
      setError(
        "firstNameError",
        "First name may only contain letters, spaces, apostrophes, and hyphens."
      );
      hasError = true;
    }

    if (rawLastName && !namePattern.test(rawLastName)) {
      setError(
        "lastNameError",
        "Last name may only contain letters, spaces, apostrophes, and hyphens."
      );
      hasError = true;
    }

    if (hasError) {
      summary.textContent =
        "Validation failed. Correct the errors shown next to each field.";
      return;
    }

    // --- XSS protection: sanitize values BEFORE display, and use textContent ---
    const safeFirstName = sanitizeInput(rawFirstName);
    const safeLastName = sanitizeInput(rawLastName);
    const safeEmail = sanitizeInput(rawEmail);

    // NOTE: we never display password back to the user – good security practice.

    const preview = [
      "✅ Registration data (XSS-protected preview):",
      "",
      `First name: ${safeFirstName}`,
      `Last name:  ${safeLastName}`,
      `Email:      ${safeEmail}`,
      "",
      "Note: Potentially dangerous characters (like <, >, \", ', /, ;) were removed",
      "before displaying this preview to reduce the risk of XSS."
    ].join("\n");

    summary.textContent = preview;

    // In a real app, here you would send sanitized data to the server using fetch()
    // with server-side validation and parameterized SQL queries to prevent SQL injection.
  });
});

// Helper to clear error messages
function clearErrors() {
  const errorSpans = document.querySelectorAll(".error");
  errorSpans.forEach((span) => {
    span.textContent = "";
  });
}

// Helper to set individual error messages
function setError(id, message) {
  const el = document.getElementById(id);
  if (el) {
    el.textContent = message;
  }
}
