// Asking the router, and changing settings.
import { reveal } from "./advanced.js";
import { fill } from "./model.js";
import { ask, dialog, field, h, id, input, wrong } from "./ui.js";
import { problemText, trouble } from "./words.js";

export class SignedOut extends Error {}

export async function call(action, given = {}) {
  const answer = await fetch(`/api/${action}`, {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-Routemox": "1" },
    body: JSON.stringify(given),
    signal: AbortSignal.timeout(20000),
  });
  if (!answer.ok) throw Object.assign(new Error(String(answer.status)), { status: answer.status });
  const found = await answer.json();
  if (found.refused?.some((r) => r.code === "sign-in")) throw new SignedOut();
  return found;
}

// For what someone asked for by a click. No answer reads like a refusal, so it is shown in the same place. Null once
// signed out: then the sign-in form is there already.
export async function request(action, given) {
  try {
    return await call(action, given);
  } catch (error) {
    if (error instanceof SignedOut) { document.dispatchEvent(new CustomEvent("signed-out")); return null; }
    return { refused: [{ code: "no-answer", text: trouble(error.status), final: true }] };
  }
}

const has = (answer, ...codes) => answer?.refused?.some((r) => codes.includes(r.code));

// As `request`, for what the router may want the password for again. Then `given` has it, for another try. Null if
// someone cancels, unless the router did it all the same, or may have.
export async function proven(action, given) {
  const first = await request(action, given);
  if (!has(first, "password-first")) return first;
  return new Promise((resolve) => {
    let running = null, answered = false; // the newest request, and whether its answer closed the question
    const wrongOne = (answer) => has(answer, "not-your-password", "too-many"), why = id("why");
    const password = input("", { type: "password", name: "password", autocomplete: "current-password", autofocus: true });
    const box = dialog("Enter your password", [h("p", { id: why }, first.refused[0].text), field("Password", password)], async (form) => {
      if (!password.value) {
        form.querySelector(".problems").textContent = "Enter your password.";
        password.focus();
        return false;
      }
      given.password = password.value;
      running = request(action, given);
      const answer = await running;
      if (!wrongOne(answer)) { answered = box.open; return true; } // a browser says a moment later that it was closed
      form.querySelector(".problems").textContent = answer.refused[0].text;
      password.select();
      return false;
    }, { action: "Continue" });
    box.setAttribute("aria-describedby", why);
    // Canceled while the router answers. If it did it all the same, its answer counts, or a new one-time password would
    // never be shown. If nobody knows whether it did, that is said too. Why it was refused interests nobody any more.
    box.addEventListener("close", async () => {
      const canceled = !answered, last = await running;
      resolve(!canceled || has(last, "no-answer", "failed") || (last && "ok" in last) ? last : null);
    });
  });
}

// What a page needs of the settings: a copy that is free to change, and the version it came from.
export async function open() {
  const { ok } = await call("settings");
  return { ...ok, settings: fill(ok.settings, ok.defaults) };
}

// Tell the form what is wrong, next to each setting where possible. Returns nothing.
export function showProblems(form, lines) {
  for (const node of form.querySelectorAll("[data-where]")) wrong(node);
  const rest = [];
  for (const { where, text } of lines) {
    const fields = [...form.querySelectorAll("[data-where]")];
    const field = where && (fields.find((f) => where === f.dataset.where) ?? fields.find((f) => where.startsWith(`${f.dataset.where}.`)));
    if (!field) { rest.push(where ? `${where}: ${text}` : text); continue; }
    if (!field.querySelector("input, select, textarea")) { rest.push(`${field.querySelector("legend").textContent}: ${text}`); continue; } // a group with nothing in it
    wrong(field, text);
    reveal(field);
  }
  form.querySelector(".problems").replaceChildren(...rest.map((t) => h("p", {}, t)));
  const first = form.querySelector("[aria-invalid]");
  first?.focus();
  first?.closest("[data-where]").scrollIntoView({ block: "nearest" }); // the focus alone may leave the words below it out of view
}

// Send an action that changes something. Offers to go ahead anyway where that is possible. Once it was accepted: what the
// router says about it, or true.
export async function act(action, wanted, form) {
  const given = { ...wanted };
  if (form) showProblems(form, []); // what was wrong with the last try says nothing about this one
  let answer = await proven(action, given);
  if (answer?.refused?.length && answer.refused.every((r) => !r.final)) {
    if (!(await ask("Do it anyway?", answer.refused.map((r) => r.text), "Do it anyway", true))) return false;
    answer = await proven(action, { ...given, anyway: true });
  }
  if (!answer) return false;
  if ("ok" in answer) {
    document.dispatchEvent(new CustomEvent("changing"));
    return answer.ok && typeof answer.ok === "object" ? answer.ok : true;
  }
  const lines = answer.refused?.map((r) => ({ text: r.text })) ?? answer.problems.map((p) => ({ where: p.where, text: problemText(p) }));
  if (form) showProblems(form, lines);
  else await ask("That was not possible", lines.map((l) => (l.where ? `${l.where}: ${l.text}` : l.text)), "OK");
  return false;
}

export const change = (opened, label, form, more = {}) => act("change", { settings: opened.settings, version: opened.version, label, ...more }, form);
