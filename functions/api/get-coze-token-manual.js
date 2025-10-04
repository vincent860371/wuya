// Cloudflare Pages Function: /api/get-coze-token-manual
// 用于生成JWT并交换Coze access_token，实现会话隔离

export async function onRequestGet(context) {
    const { request, env } = context;
    
    try {
        // 获取URL参数
        const url = new URL(request.url);
        const studentId = url.searchParams.get('student_id');
        
        // 验证参数
        if (!studentId) {
            return errorResponse('student_id is required', 400);
        }
        
        // 检查环境变量
        if (!env.COZE_APP_ID || !env.COZE_KEY_ID || !env.COZE_PRIVATE_KEY) {
            return errorResponse('Missing required environment variables', 500);
        }
        
        // 1. 生成JWT
        const jwt = await createJWT(env.COZE_APP_ID, env.COZE_KEY_ID, 'api.coze.cn', studentId, env.COZE_PRIVATE_KEY);
        
        // 2. 交换access_token
        const tokenResponse = await fetch('https://api.coze.cn/api/permission/oauth2/token', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                'Authorization': `Bearer ${jwt}`
            },
            body: JSON.stringify({
                duration_seconds: 86399,
                grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer'
            })
        });
        
        if (!tokenResponse.ok) {
            const errorText = await tokenResponse.text();
            console.error('Coze API error:', errorText);
            return errorResponse('Failed to exchange token from Coze API', 500);
        }
        
        const tokenData = await tokenResponse.json();
        
        // 3. 返回结果
        return new Response(JSON.stringify({
            access_token: tokenData.access_token,
            expires_in: tokenData.expires_in,
            session_name: studentId,
            success: true
        }), {
            headers: {
                'Content-Type': 'application/json',
                'Access-Control-Allow-Origin': '*',
                'Access-Control-Allow-Methods': 'GET, OPTIONS',
                'Access-Control-Allow-Headers': 'Content-Type'
            }
        });
        
    } catch (error) {
        console.error('Error in get-coze-token-manual:', error);
        return errorResponse('Internal server error', 500);
    }
}

// 处理OPTIONS请求（CORS预检）
export async function onRequestOptions(context) {
    return new Response(null, {
        headers: {
            'Access-Control-Allow-Origin': '*',
            'Access-Control-Allow-Methods': 'GET, OPTIONS',
            'Access-Control-Allow-Headers': 'Content-Type',
            'Access-Control-Max-Age': '86400'
        }
    });
}

// 核心函数：生成JWT
async function createJWT(appId, keyId, audience, studentId, privateKeyPEM) {
    // 移除PEM格式的头尾和换行符
    const privateKeyContent = privateKeyPEM
        .replace(/-----BEGIN PRIVATE KEY-----/, '')
        .replace(/-----END PRIVATE KEY-----/, '')
        .replace(/\n/g, '')
        .trim();
    
    // 解码base64私钥
    const privateKeyBytes = Uint8Array.from(atob(privateKeyContent), c => c.charCodeAt(0));
    
    // 导入私钥
    const privateKey = await crypto.subtle.importKey(
        'pkcs8',
        privateKeyBytes,
        {
            name: 'RSASSA-PKCS1-v1_5',
            hash: 'SHA-256'
        },
        false,
        ['sign']
    );
    
    // JWT header
    const header = {
        alg: 'RS256',
        typ: 'JWT',
        kid: keyId
    };
    
    // JWT payload
    const payload = {
        iss: appId,
        aud: audience,
        iat: Math.floor(Date.now() / 1000),
        exp: Math.floor(Date.now() / 1000) + 3600, // 1小时过期
        jti: `${studentId}-${Date.now()}-${crypto.randomUUID()}`,
        session_name: studentId  // 🔑 会话隔离的核心字段
    };
    
    // Base64编码header和payload
    const base64UrlEncode = (str) => {
        return btoa(JSON.stringify(str))
            .replace(/\+/g, '-')
            .replace(/\//g, '_')
            .replace(/=/g, '');
    };
    
    const encodedHeader = base64UrlEncode(header);
    const encodedPayload = base64UrlEncode(payload);
    const signingInput = `${encodedHeader}.${encodedPayload}`;
    
    // 签名
    const signature = await crypto.subtle.sign(
        'RSASSA-PKCS1-v1_5',
        privateKey,
        new TextEncoder().encode(signingInput)
    );
    
    // Base64编码签名
    const encodedSignature = btoa(String.fromCharCode(...new Uint8Array(signature)))
        .replace(/\+/g, '-')
        .replace(/\//g, '_')
        .replace(/=/g, '');
    
    // 组合JWT
    return `${encodedHeader}.${encodedPayload}.${encodedSignature}`;
}

// 错误响应函数
function errorResponse(message, status = 500) {
    return new Response(JSON.stringify({
        error: message,
        success: false
    }), {
        status: status,
        headers: {
            'Content-Type': 'application/json',
            'Access-Control-Allow-Origin': '*',
            'Access-Control-Allow-Methods': 'GET, OPTIONS',
            'Access-Control-Allow-Headers': 'Content-Type'
        }
    });
}