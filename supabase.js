// ==========================================================
// Supabase Client Configuration & Shared Session Helpers
// ==========================================================

const SUPABASE_URL = "https://pfvqssaixfqimmkhwtrx.supabase.co";
const SUPABASE_KEY = "sb_publishable_bKStMdErEUVRaolffEwQQA_VfYLC8pJ";
const STORAGE_BUCKET = "leave-documents";

// Initialize Supabase Client if library is loaded
let supabaseClient = null;

if (typeof supabase !== "undefined" && typeof supabase.createClient === "function") {
    supabaseClient = supabase.createClient(SUPABASE_URL, SUPABASE_KEY);
} else {
    console.warn("Supabase library not yet loaded. Ensure @supabase/supabase-js is included before supabase.js");
}

function isRpcMissingError(error) {
    if (!error) return false;
    const msg = (error.message || "").toLowerCase();
    return error.code === "PGRST202" || error.code === "42883" || msg.includes("could not find the function");
}

function escapeHtml(value) {
    return String(value ?? "")
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;")
        .replace(/'/g, "&#39;");
}

function getSafeDocumentHref(url) {
    if (!url || typeof url !== "string") return null;
    const trimmed = url.trim();
    if (
        trimmed.startsWith("https://") ||
        trimmed.startsWith("http://") ||
        trimmed.startsWith("data:image/") ||
        trimmed.startsWith("data:application/pdf")
    ) {
        return trimmed;
    }
    return null;
}

function getSessionItem(key) {
    try {
        const raw = sessionStorage.getItem(key);
        return raw ? JSON.parse(raw) : null;
    } catch (e) {
        return null;
    }
}

function setSessionItem(key, value) {
    try {
        sessionStorage.setItem(key, JSON.stringify(value));
    } catch (e) {
        console.warn("Session storage unavailable:", e);
    }
}

function removeSessionItem(key) {
    try {
        sessionStorage.removeItem(key);
    } catch (e) {}
}

// Make accessible globally
window.supabaseClient = supabaseClient;
window.SUPABASE_URL = SUPABASE_URL;
window.SUPABASE_KEY = SUPABASE_KEY;
window.STORAGE_BUCKET = STORAGE_BUCKET;
window.isRpcMissingError = isRpcMissingError;
window.escapeHtml = escapeHtml;
window.getSafeDocumentHref = getSafeDocumentHref;
window.getSessionStudent = () => getSessionItem("currentStudent");
window.setSessionStudent = (data) => setSessionItem("currentStudent", data);
window.clearSessionStudent = () => removeSessionItem("currentStudent");
window.getSessionAdmin = () => getSessionItem("adminUser");
window.setSessionAdmin = (data) => setSessionItem("adminUser", data);
window.clearSessionAdmin = () => removeSessionItem("adminUser");
