"use strict";

function initRegisterForm() {
  const form = document.getElementById("register-form");
  if (!form) return;

  const login = document.getElementById("register-login");
  const password = document.getElementById("register-password");
  const terms = document.getElementById("register-terms");
  const submit = document.getElementById("register-submit");
  if (!login || !password || !terms || !submit) return;

  const LOGIN_MIN = 5;
  const LOGIN_MAX = 20;
  const PASSWORD_MIN = 8;

  function isReady() {
    const log = login.value.trim();
    if (log.length < LOGIN_MIN || log.length > LOGIN_MAX) return false;
    if (password.value.length < PASSWORD_MIN) return false;
    if (!terms.checked) return false;
    return true;
  }

  function update() {
    submit.disabled = !isReady();
  }

  login.addEventListener("input", update);
  password.addEventListener("input", update);
  terms.addEventListener("change", update);
  update();
}

function startAuthScripts() {
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", initRegisterForm);
  } else {
    initRegisterForm();
  }
}

startAuthScripts();
