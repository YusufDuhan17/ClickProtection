import { getToken } from "./auth.js";
import { getApiBaseUrl, getMockQueryString, normalizeCaseSlug } from "./utils.js";

const API_BASE = getApiBaseUrl();

class ApiError extends Error {
  constructor(message, status, payload = null) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.payload = payload;
  }
}

function buildUrl(path) {
  const query = getMockQueryString();
  if (!query) return `${API_BASE}${path}`;

  const joinChar = path.includes("?") ? "&" : "?";
  return `${API_BASE}${path}${joinChar}${query}`;
}

async function requestWithMock(path, options = {}) {
  const token = getToken();
  const headers = {
    "Content-Type": "application/json",
    ...(options.headers || {})
  };

  if (token) {
    headers.Authorization = `Bearer ${token}`;
  }

  const response = await fetch(buildUrl(path), {
    ...options,
    cache: "no-store",
    headers
  });

  if (!response.ok) {
    let message = `API error: ${response.status}`;
    let payload = null;

    try {
      payload = await response.json();
      message = payload.error || message;
    } catch {
      // Keep fallback message when non-JSON response arrives.
    }

    throw new ApiError(message, response.status, payload);
  }

  return response.json();
}

export async function fetchHealth() {
  return requestWithMock("/health");
}

export async function fetchCases() {
  return requestWithMock("/cases");
}

export async function fetchCaseBySlug(slug) {
  return requestWithMock(`/cases/${normalizeCaseSlug(slug)}`);
}

export async function checkCaseAccess(slug) {
  return requestWithMock(`/cases/${normalizeCaseSlug(slug)}/access-check`);
}

export async function gradeCase(slug, selectedKillers) {
  return requestWithMock(`/cases/${normalizeCaseSlug(slug)}/grade`, {
    method: "POST",
    body: JSON.stringify({ selectedKillers })
  });
}

