export const isWebAuthnSupported = () =>
  typeof window !== 'undefined' &&
  typeof window.PublicKeyCredential !== 'undefined' &&
  typeof navigator !== 'undefined' &&
  !!navigator.credentials?.create &&
  !!navigator.credentials?.get;

export const decodeBase64Url = (value) => {
  const normalized = String(value || '').replace(/-/g, '+').replace(/_/g, '/');
  const padded = normalized + '='.repeat((4 - (normalized.length % 4 || 4)) % 4);
  const binary = window.atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
};

export const encodeBase64Url = (value) => {
  const bytes = value instanceof Uint8Array ? value : new Uint8Array(value || []);
  let binary = '';
  bytes.forEach((byte) => {
    binary += String.fromCharCode(byte);
  });
  return window.btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
};

export const serializeAuthenticatorTransports = (response) => {
  if (!response || typeof response.getTransports !== 'function') return [];
  try {
    const transports = response.getTransports();
    return Array.isArray(transports) ? transports : [];
  } catch (_) {
    return [];
  }
};

export const createBrowserPasskey = async (options) => {
  if (!isWebAuthnSupported()) {
    throw new Error('WebAuthn is not available in this browser.');
  }
  const publicKey = {
    ...options.publicKey,
    challenge: decodeBase64Url(options.publicKey.challenge),
    user: {
      ...options.publicKey.user,
      id: decodeBase64Url(options.publicKey.user.id)
    },
    excludeCredentials: (options.publicKey.excludeCredentials || []).map((item) => ({
      ...item,
      id: decodeBase64Url(item.id)
    }))
  };
  const credential = await navigator.credentials.create({ publicKey });
  if (!credential || !credential.response || typeof credential.response.getPublicKey !== 'function') {
    throw new Error('This browser did not return a usable WebAuthn public key.');
  }
  const publicKeyBuffer = credential.response.getPublicKey();
  const authenticatorData = credential.response.getAuthenticatorData?.();
  if (!publicKeyBuffer || !authenticatorData) {
    throw new Error('Unable to extract WebAuthn registration data from this browser.');
  }
  return {
    credentialId: credential.id,
    publicKey: encodeBase64Url(new Uint8Array(publicKeyBuffer)),
    algorithm: credential.response.getPublicKeyAlgorithm?.() || 0,
    authenticatorData: encodeBase64Url(new Uint8Array(authenticatorData)),
    clientDataJSON: encodeBase64Url(new Uint8Array(credential.response.clientDataJSON)),
    transports: serializeAuthenticatorTransports(credential.response)
  };
};

export const getBrowserPasskeyAssertion = async (options) => {
  if (!isWebAuthnSupported()) {
    throw new Error('WebAuthn is not available in this browser.');
  }
  const publicKey = {
    ...options,
    challenge: decodeBase64Url(options.challenge),
    allowCredentials: (options.allowCredentials || []).map((item) => ({
      ...item,
      id: decodeBase64Url(item.id)
    }))
  };
  const credential = await navigator.credentials.get({ publicKey });
  if (!credential || !credential.response) {
    throw new Error('No passkey assertion was returned by the browser.');
  }
  return {
    credentialId: credential.id,
    authenticatorData: encodeBase64Url(new Uint8Array(credential.response.authenticatorData)),
    clientDataJSON: encodeBase64Url(new Uint8Array(credential.response.clientDataJSON)),
    signature: encodeBase64Url(new Uint8Array(credential.response.signature))
  };
};
