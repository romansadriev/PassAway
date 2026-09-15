// Runs in the page's MAIN world at document_start (top frame only) and
// routes navigator.credentials.create()/get() for public-key credentials to
// PassAway via the content script. This script holds no secrets and makes no
// security decisions: the background validates the rp_id against the origin
// the *browser* reports for the frame, and every use needs a click in
// PassAway's own window. If PassAway can't or shouldn't handle a request,
// the browser's native implementation is called instead.

(() => {
  const credentials = navigator.credentials;
  if (!credentials || typeof window.PublicKeyCredential !== "function") return;

  // Captured before any page script runs.
  const nativeCreate = credentials.create.bind(credentials);
  const nativeGet = credentials.get.bind(credentials);
  const post = window.postMessage.bind(window);
  const addListener = window.addEventListener.bind(window);
  const removeListener = window.removeEventListener.bind(window);
  const btoa_ = window.btoa.bind(window);
  const atob_ = window.atob.bind(window);
  const PKC = window.PublicKeyCredential;
  const AttestationResponse = window.AuthenticatorAttestationResponse;
  const AssertionResponse = window.AuthenticatorAssertionResponse;
  const origin = location.origin;
  let counter = 0;

  type Json = Record<string, unknown>;

  function bytes(source: BufferSource): Uint8Array {
    return source instanceof ArrayBuffer ? new Uint8Array(source) : new Uint8Array(source.buffer, source.byteOffset, source.byteLength);
  }

  function b64url(source: BufferSource): string {
    let binary = "";
    for (const b of bytes(source)) binary += String.fromCharCode(b);
    return btoa_(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  function fromB64url(value: string): ArrayBuffer {
    const base64 = value.replace(/-/g, "+").replace(/_/g, "/");
    const binary = atob_(base64 + "===".slice((base64.length + 3) % 4));
    const out = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
    return out.buffer;
  }

  const descriptor = (c: PublicKeyCredentialDescriptor) => ({ type: c.type, id: b64url(c.id), transports: c.transports });

  function creationJson(pk: PublicKeyCredentialCreationOptions): string {
    return JSON.stringify({
      rp: { id: pk.rp.id, name: pk.rp.name },
      user: { id: b64url(pk.user.id), name: pk.user.name, displayName: pk.user.displayName },
      challenge: b64url(pk.challenge),
      pubKeyCredParams: pk.pubKeyCredParams,
      timeout: pk.timeout,
      excludeCredentials: (pk.excludeCredentials ?? []).map(descriptor),
      authenticatorSelection: pk.authenticatorSelection,
      attestation: pk.attestation,
    });
  }

  function requestJson(pk: PublicKeyCredentialRequestOptions): string {
    return JSON.stringify({
      challenge: b64url(pk.challenge),
      rpId: pk.rpId,
      allowCredentials: (pk.allowCredentials ?? []).map(descriptor),
      userVerification: pk.userVerification,
      timeout: pk.timeout,
    });
  }

  function ask(kind: "create" | "get", optionsJson: string, signal?: AbortSignal | null): Promise<Json> {
    const id = `passaway-${Date.now()}-${counter++}`;
    return new Promise((resolve, reject) => {
      const onMessage = (event: MessageEvent) => {
        if (event.source !== window || event.data?.source !== "passaway-content" || event.data.id !== id) return;
        cleanup();
        resolve(event.data.result as Json);
      };
      const onAbort = () => {
        cleanup();
        reject(new DOMException("The operation was aborted.", "AbortError"));
      };
      const cleanup = () => {
        removeListener("message", onMessage);
        signal?.removeEventListener("abort", onAbort);
      };
      addListener("message", onMessage);
      signal?.addEventListener("abort", onAbort);
      post({ source: "passaway-page", id, kind, optionsJson }, origin);
    });
  }

  function define(target: object, props: Record<string, unknown>) {
    for (const [key, value] of Object.entries(props)) {
      Object.defineProperty(target, key, { value, enumerable: true, configurable: false, writable: false });
    }
    return target;
  }

  function registrationCredential(json: Json): Credential {
    const r = json.response as Record<string, string | number | string[]>;
    const authData = fromB64url(r.authenticatorData as string);
    const publicKey = fromB64url(r.publicKey as string);
    const response = define(Object.create(AttestationResponse.prototype), {
      clientDataJSON: fromB64url(r.clientDataJSON as string),
      attestationObject: fromB64url(r.attestationObject as string),
      getAuthenticatorData: () => authData,
      getPublicKey: () => publicKey,
      getPublicKeyAlgorithm: () => r.publicKeyAlgorithm,
      getTransports: () => r.transports,
    });
    return credential(json, response);
  }

  function assertionCredential(json: Json): Credential {
    const r = json.response as Record<string, string>;
    const response = define(Object.create(AssertionResponse.prototype), {
      clientDataJSON: fromB64url(r.clientDataJSON),
      authenticatorData: fromB64url(r.authenticatorData),
      signature: fromB64url(r.signature),
      userHandle: r.userHandle ? fromB64url(r.userHandle) : null,
    });
    return credential(json, response);
  }

  function credential(json: Json, response: object): Credential {
    return define(Object.create(PKC.prototype), {
      id: json.id,
      rawId: fromB64url(json.id as string),
      type: "public-key",
      authenticatorAttachment: "platform",
      response,
      getClientExtensionResults: () => json.clientExtensionResults ?? {},
      toJSON: () => json,
    }) as Credential;
  }

  async function route(kind: "create" | "get", options: CredentialCreationOptions | CredentialRequestOptions | undefined) {
    const result = await ask(
      kind,
      kind === "create"
        ? creationJson((options as CredentialCreationOptions).publicKey!)
        : requestJson((options as CredentialRequestOptions).publicKey!),
      options?.signal,
    );
    if ("error" in result) {
      const error = result.error as { name: string; message: string };
      throw new DOMException(error.message, error.name);
    }
    if ("response" in result) {
      const json = result.response as Json;
      return kind === "create" ? registrationCredential(json) : assertionCredential(json);
    }
    return null; // fallback
  }

  credentials.create = async function (options?: CredentialCreationOptions) {
    if (!options?.publicKey) return nativeCreate(options);
    const credential = await route("create", options);
    return credential ?? nativeCreate(options);
  };

  credentials.get = async function (options?: CredentialRequestOptions) {
    // Conditional (autofill-UI) mediation stays with the browser.
    if (!options?.publicKey || options.mediation === "conditional") return nativeGet(options);
    const credential = await route("get", options);
    return credential ?? nativeGet(options);
  };
})();
