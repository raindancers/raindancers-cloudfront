import cf from 'cloudfront';
var crypto = require('crypto');

const kvsHandle = cf.kvs();

const AZURE_TENANT_ID = 'TENANT_ID_PLACEHOLDER';
const AZURE_AUTHENTICATION_DOMAIN = 'AUTHENTICATION_DOMAIN_PLACEHOLDER';
const AZURE_CLIENT_ID = 'CLIENT_ID_PLACEHOLDER';
const REDIRECT_URI = 'REDIRECT_URI_PLACEHOLDER';
const COOKIE_DOMAIN = 'COOKIE_DOMAIN_PLACEHOLDER';
const ENABLE_HEADER_INJECTION = ENABLE_HEADER_INJECTION_PLACEHOLDER;
const HEADER_INJECTION_MAP = HEADER_INJECTION_MAP_PLACEHOLDER;
const HEADER_INJECTION_KEYS = HEADER_INJECTION_KEYS_PLACEHOLDER;
const ENABLE_REFRESH = ENABLE_REFRESH_PLACEHOLDER;

function base64urlDecode(str) {
    var base64 = str.replace(/-/g, '+').replace(/_/g, '/');
    while (base64.length % 4) {
        base64 += '=';
    }
    return atob(base64);
}

function constantTimeCompare(a, b) {
    if (a.length !== b.length) {
        return false;
    }
    var result = 0;
    for (var i = 0; i < a.length; i++) {
        result |= a.charCodeAt(i) ^ b.charCodeAt(i);
    }
    return result === 0;
}

async function validateHmacSignature(token) {
    var parts = token.split('.');
    if (parts.length !== 3) {
        return false;
    }
    
    var signingInput = parts[0] + '.' + parts[1];
    var providedSignature = parts[2];
    
    try {
        // Get current secret
        var secret = await kvsHandle.get('jwt.secret');
        if (!secret) {
            return false;
        }
        
        // Try current secret first
        var hmac = crypto.createHmac('sha256', secret);
        hmac.update(signingInput);
        var computedSignature = hmac.digest('base64url');
        
        if (constantTimeCompare(computedSignature, providedSignature)) {
            return true;  // Valid with current secret
        }
        
        // Try old secret (for tokens signed before rotation)
        try {
            var oldSecret = await kvsHandle.get('jwt.secret.old');
            if (oldSecret) {
                var oldHmac = crypto.createHmac('sha256', oldSecret);
                oldHmac.update(signingInput);
                var oldComputedSignature = oldHmac.digest('base64url');
                
                if (constantTimeCompare(oldComputedSignature, providedSignature)) {
                    console.log('Token validated with old secret (pre-rotation)');
                    return true;  // Valid with old secret
                }
            }
        } catch (e) {
            // Old secret doesn't exist (first deployment or old secret expired)
        }
        
        return false;  // Invalid signature with both secrets
    } catch (e) {
        return false;
    }
}

function generateCodeVerifier() {
    var chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~';
    var result = '';
    for (var i = 0; i < 43; i++) {
        result += chars.charAt(Math.floor(Math.random() * chars.length));
    }
    return result;
}

function generateCodeChallenge(verifier) {
    var hash = crypto.createHash('sha256');
    hash.update(verifier);
    return hash.digest('base64url');
}

function generateState(originalPath, host) {
    var randomPart = Math.random().toString(36).substring(2) + Date.now().toString(36);
    var stateObj = {
        r: randomPart,
        p: originalPath,
        h: host
    };
    return btoa(JSON.stringify(stateObj)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=/g, '');
}

function buildAzureAuthUrl(state, codeChallenge, host) {
    var redirectUri = host ? 'https://' + host + '/oauth2/callback' : REDIRECT_URI;
    var params = [
        'client_id=' + encodeURIComponent(AZURE_CLIENT_ID),
        'redirect_uri=' + encodeURIComponent(redirectUri),
        'response_type=code',
        'scope=' + encodeURIComponent(ENABLE_REFRESH ? 'openid profile email offline_access' : 'openid profile email'),
        'state=' + encodeURIComponent(state),
        'code_challenge=' + encodeURIComponent(codeChallenge),
        'code_challenge_method=S256'
    ];
    
    return 'https://' + AZURE_AUTHENTICATION_DOMAIN + '/' + AZURE_TENANT_ID + 
           '/oauth2/v2.0/authorize?' + params.join('&');
}

function getOriginalPath(request) {
    var qs = request.querystring;
    if (!qs) {
        return request.uri;
    }
    if (typeof qs === 'object') {
        var params = [];
        for (var key in qs) {
            if (qs.hasOwnProperty(key)) {
                var val = qs[key];
                if (val && val.value !== undefined) {
                    params.push(encodeURIComponent(key) + '=' + encodeURIComponent(val.value));
                } else {
                    params.push(encodeURIComponent(key) + '=' + encodeURIComponent(val));
                }
            }
        }
        return request.uri + (params.length > 0 ? '?' + params.join('&') : '');
    }
    return request.uri + '?' + qs;
}

// A live PKCE sign-in is represented by the pair of cookies (oauth_state +
// code_verifier) minted on the redirect that started it. The browser drops both
// at Max-Age=600, so their PRESENCE (with a well-formed, decodable state) is the
// practical "unexpired flow" signal available to a CloudFront Function — it has
// no way to read a cookie's own expiry. Reusing an existing pair instead of
// minting a new one is what stops a redirect provoked mid-sign-in (e.g. a
// background notification poll from a sibling panel on the shared cookie domain)
// from overwriting the state the in-flight sign-in carries, which the callback
// compares strictly and rejects with "400 Invalid state parameter".
function inflightAuthFlow(cookies) {
    if (!cookies) { return null; }
    var stateCookie = cookies.oauth_state;
    var verifierCookie = cookies.code_verifier;
    if (!stateCookie || !stateCookie.value || !verifierCookie || !verifierCookie.value) {
        return null;
    }
    try {
        JSON.parse(base64urlDecode(stateCookie.value));
    } catch (e) {
        return null;
    }
    return { state: stateCookie.value, codeVerifier: verifierCookie.value };
}

function redirectToAuth(originalPath, host, cookies) {
    var domainAttr = COOKIE_DOMAIN ? '; Domain=' + COOKIE_DOMAIN : '';

    // If a sign-in is already in flight, reissue the redirect REUSING its state
    // and verifier, and set NO cookies — do not clobber the live flow. The
    // challenge is re-derived from the stored verifier so the authorize URL stays
    // consistent with the PKCE exchange the callback performs for whichever flow
    // completes.
    var inflight = inflightAuthFlow(cookies);
    if (inflight) {
        var reusedChallenge = generateCodeChallenge(inflight.codeVerifier);
        return {
            statusCode: 302,
            headers: {
                location: { value: buildAzureAuthUrl(inflight.state, reusedChallenge, host) },
                'cache-control': { value: 'no-store' }
            }
        };
    }

    var state = generateState(originalPath, host);
    var codeVerifier = generateCodeVerifier();
    var codeChallenge = generateCodeChallenge(codeVerifier);
    return {
        statusCode: 302,
        headers: {
            location: { value: buildAzureAuthUrl(state, codeChallenge, host) },
            'cache-control': { value: 'no-store' }
        },
        cookies: {
            oauth_state: {
                value: state,
                attributes: 'HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=600' + domainAttr
            },
            code_verifier: {
                value: codeVerifier,
                attributes: 'HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=600' + domainAttr
            }
        }
    };
}

// Redirect to refresh endpoint for silent token renewal.
function redirectToRefresh(originalPath, host) {
    var returnTo = originalPath;
    if (host) {
        returnTo = 'https://' + host + originalPath;
    }
    return {
        statusCode: 302,
        headers: {
            location: { value: '/oauth2/refresh?return_to=' + encodeURIComponent(returnTo) },
            'cache-control': { value: 'no-store' }
        }
    };
}

async function handler(event) {
    var request = event.request;

    // Strip externally-provided identity headers (prevents spoofing from outside CloudFront)
    if (ENABLE_HEADER_INJECTION) {
        var headersToStrip = HEADER_INJECTION_KEYS;
        for (var h = 0; h < headersToStrip.length; h++) {
            delete request.headers[headersToStrip[h]];
        }
    }
    
    // Skip auth check for OAuth callback path
    if (request.uri.indexOf('/oauth2/') === 0) {
        return request;
    }
    
    var cookies = request.cookies;
    var host = request.headers.host ? request.headers.host.value : '';
    
    // Check for session cookie (supports both __Secure- with domain and __Host- without)
    var sessionCookie = cookies['__Secure-auth_session'] || cookies['__Host-auth_session'];
    if (!sessionCookie) {
        return redirectToAuth(getOriginalPath(request), host, request.cookies);
    }
    
    var token = sessionCookie.value;
    
    if (!token || token.length === 0) {
        return redirectToAuth(getOriginalPath(request), host, request.cookies);
    }
    
    try {
        var originalPath = getOriginalPath(request);
        var parts = token.split('.');
        
        if (parts.length !== 3) {
            return redirectToAuth(originalPath, host, request.cookies);
        }
        
        var isValid = await validateHmacSignature(token);
        if (!isValid) {
            return redirectToAuth(originalPath, host, request.cookies);
        }
        
        var payload = JSON.parse(base64urlDecode(parts[1]));
        var now = Math.floor(Date.now() / 1000);
        
        if (payload.exp && payload.exp < now) {
            if (ENABLE_REFRESH) {
                return redirectToRefresh(originalPath, host);
            }
            return redirectToAuth(originalPath, host, request.cookies);
        }
        
        // Check if session is revoked (denylist approach)
        var jti = payload.jti;
        if (jti) {
            try {
                var isRevoked = await kvsHandle.get('revoked:' + jti);
                if (isRevoked) {
                    console.log('Session revoked: ' + jti);
                    return redirectToAuth(originalPath, host, request.cookies);
                }
            } catch (e) {
                console.log('KVS error checking revocation: ' + e);
            }
        }

        // Inject identity claims as headers for origin (when enabled)
        if (ENABLE_HEADER_INJECTION) {
            var mapping = HEADER_INJECTION_MAP;
            for (var headerName in mapping) {
                if (mapping.hasOwnProperty(headerName)) {
                    var claimKey = mapping[headerName];
                    var claimValue = payload[claimKey];
                    if (claimValue !== undefined && claimValue !== null) {
                        request.headers[headerName] = { value: String(claimValue) };
                    }
                }
            }
        }
        
        return request;
    } catch (e) {
        return redirectToAuth(getOriginalPath(request), host, request.cookies);
    }
}
