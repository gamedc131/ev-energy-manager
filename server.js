const http = require('http');
const fs = require('fs');
const path = require('path');
const url = require('url');
const crypto = require('crypto');

const PORT = 3000;
const DATA_FILE = './data.json';

// JWT 密钥 (生产环境应该从环境变量读取)
const JWT_SECRET = crypto.randomBytes(32).toString('hex');

// 数据结构
let data = {
    users: [],
    vehicles: [],
    records: [],
    settings: []
};

// 加载数据
function loadData() {
    try {
        if (fs.existsSync(DATA_FILE)) {
            const content = fs.readFileSync(DATA_FILE, 'utf8');
            data = JSON.parse(content);
            console.log(`✓ 数据已加载: ${data.users.length} 用户, ${data.vehicles.length} 车辆, ${data.records.length} 记录`);

            // 迁移旧用户密码到哈希格式
            let migrated = false;
            data.users = data.users.map(user => {
                if (!user.salt) {
                    migrated = true;
                    const salt = crypto.randomBytes(16).toString('hex');
                    const hashedPassword = hashPassword(user.password, salt);
                    console.log(`[迁移] 用户 ${user.username} 密码已迁移到哈希格式`);
                    return { ...user, password: hashedPassword, salt };
                }
                return user;
            });

            if (migrated) {
                saveData();
                console.log('✓ 密码迁移完成');
            }
        } else {
            console.log('✓ 创建新数据文件');
            saveData();
        }
    } catch (err) {
        console.error('加载数据失败:', err.message);
        data = { users: [], vehicles: [], records: [], settings: [] };
        saveData();
    }
}

// 保存数据
function saveData() {
    try {
        fs.writeFileSync(DATA_FILE, JSON.stringify(data, null, 2));
    } catch (err) {
        console.error('保存数据失败:', err.message);
    }
}

// 生成 ID
function generateId() {
    return Date.now().toString(36) + Math.random().toString(36).substring(2);
}

// 密码哈希 (使用 SHA256 + Salt)
function hashPassword(password, salt) {
    return crypto.createHash('sha256').update(password + salt).digest('hex');
}

// 验证密码
function verifyPassword(password, hashedPassword, salt) {
    return hashPassword(password, salt) === hashedPassword;
}

// 生成 JWT Token
function generateToken(userId, username) {
    const payload = {
        userId,
        username,
        exp: Math.floor(Date.now() / 1000) + (7 * 24 * 60 * 60), // 7天过期
        iat: Math.floor(Date.now() / 1000)
    };

    // 简化的 JWT 实现 (Base64 编码的 payload)
    const header = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).toString('base64url');
    const payloadEncoded = Buffer.from(JSON.stringify(payload)).toString('base64url');
    const signature = crypto
        .createHmac('sha256', JWT_SECRET)
        .update(`${header}.${payloadEncoded}`)
        .digest('base64url');

    return `${header}.${payloadEncoded}.${signature}`;
}

// 验证 JWT Token
function verifyToken(token) {
    try {
        const [header, payload, signature] = token.split('.');
        const expectedSignature = crypto
            .createHmac('sha256', JWT_SECRET)
            .update(`${header}.${payload}`)
            .digest('base64url');

        if (signature !== expectedSignature) return null;

        const decoded = JSON.parse(Buffer.from(payload, 'base64url').toString());

        // 检查过期时间
        if (decoded.exp < Math.floor(Date.now() / 1000)) return null;

        return decoded;
    } catch (error) {
        return null;
    }
}

// 解析请求体
function parseRequestBody(req) {
    return new Promise((resolve, reject) => {
        let body = '';
        req.on('data', chunk => body += chunk);
        req.on('end', () => {
            try {
                resolve(JSON.parse(body));
            } catch (e) {
                reject(e);
            }
        });
        req.on('error', reject);
    });
}

loadData();

// 创建 HTTP 服务器
const server = http.createServer(async (req, res) => {
    const parsedUrl = url.parse(req.url, true);
    const pathname = parsedUrl.pathname;

    console.log(`[${new Date().toLocaleTimeString()}] ${req.method} ${pathname}`);

    // CORS
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, DELETE, PUT, OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type');

    if (req.method === 'OPTIONS') {
        res.writeHead(200);
        res.end();
        return;
    }

    // 静态文件
    if (req.method === 'GET' && !pathname.startsWith('/api/')) {
        // favicon.ico 返回204 (无内容)
        if (pathname === '/favicon.ico') {
            res.writeHead(204);
            res.end();
            return;
        }

        let filePath = pathname === '/' ? '/index.html' : pathname;
        const fullPath = path.join(__dirname, filePath);

        if (fs.existsSync(fullPath)) {
            const ext = path.extname(filePath);
            const contentType = {
                '.html': 'text/html; charset=utf-8',
                '.js': 'application/javascript; charset=utf-8',
                '.css': 'text/css; charset=utf-8',
                '.json': 'application/json; charset=utf-8',
                '.ico': 'image/x-icon',
                '.png': 'image/png'
            }[ext] || 'text/plain';

            res.writeHead(200, { 'Content-Type': contentType });
            res.end(fs.readFileSync(fullPath));
        } else {
            res.writeHead(404, { 'Content-Type': 'text/html; charset=utf-8' });
            res.end('<h1>404 - 文件不存在</h1>');
        }
        return;
    }

    // API 路由
    if (req.method === 'POST' && pathname === '/api/register') {
        try {
            const { username, password } = await parseRequestBody(req);

            if (!username || !password || password.length < 6) {
                res.writeHead(400, { 'Content-Type': 'application/json; charset=utf-8' });
                res.end(JSON.stringify({ error: '用户名或密码无效（密码至少6位）' }));
                return;
            }

            const existingUser = data.users.find(u => u.username === username);
            if (existingUser) {
                res.writeHead(400, { 'Content-Type': 'application/json; charset=utf-8' });
                res.end(JSON.stringify({ error: '用户名已存在' }));
                return;
            }

            // 生成随机盐并哈希密码
            const salt = crypto.randomBytes(16).toString('hex');
            const hashedPassword = hashPassword(password, salt);

            const newUser = {
                id: generateId(),
                username,
                password: hashedPassword,
                salt,
                created_at: new Date().toISOString()
            };
            data.users.push(newUser);
            saveData();

            console.log(`[注册] 用户名: ${username}, 用户ID: ${newUser.id}`);

            res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
            res.end(JSON.stringify({ success: true, message: '注册成功' }));
        } catch (error) {
            console.error('[注册失败]', error);
            res.writeHead(500, { 'Content-Type': 'application/json; charset=utf-8' });
            res.end(JSON.stringify({ error: '注册失败' }));
        }
        return;
    }

    if (req.method === 'POST' && pathname === '/api/login') {
        try {
            const { username, password } = await parseRequestBody(req);

            const user = data.users.find(u => u.username === username);
            if (!user || !verifyPassword(password, user.password, user.salt)) {
                res.writeHead(401, { 'Content-Type': 'application/json; charset=utf-8' });
                res.end(JSON.stringify({ error: '用户名或密码错误' }));
                return;
            }

            const token = generateToken(user.id, user.username);

            console.log(`[登录] 用户名: ${username}, 用户ID: ${user.id}`);

            res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
            res.end(JSON.stringify({ success: true, token, userId: user.id, username: user.username }));
        } catch (error) {
            console.error('[登录失败]', error);
            res.writeHead(500, { 'Content-Type': 'application/json; charset=utf-8' });
            res.end(JSON.stringify({ error: '登录失败' }));
        }
        return;
    }

    if (req.method === 'POST' && pathname === '/api/logout') {
        const sessionId = req.headers['x-session-id'];
        if (sessionId) {
            sessions.delete(sessionId);
        }
        res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
        res.end(JSON.stringify({ success: true }));
        return;
    }

    // 验证Token接口
    if (req.method === 'GET' && pathname === '/api/verify-token') {
        const authHeader = req.headers['authorization'];
        const token = authHeader?.startsWith('Bearer ') ? authHeader.substring(7) : null;
        const decoded = verifyToken(token);

        if (decoded) {
            res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
            res.end(JSON.stringify({ valid: true, username: decoded.username }));
        } else {
            res.writeHead(401, { 'Content-Type': 'application/json; charset=utf-8' });
            res.end(JSON.stringify({ error: 'Token无效或已过期' }));
        }
        return;
    }

    if (req.method === 'POST' && pathname === '/api/logout') {
        const sessionId = req.headers['x-session-id'];
        if (sessionId) {
            sessions.delete(sessionId);
        }
        res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
        res.end(JSON.stringify({ success: true }));
        return;
    }

    // 认证中间件
    const authHeader = req.headers['authorization'];
    const token = authHeader?.startsWith('Bearer ') ? authHeader.substring(7) : null;
    const decoded = verifyToken(token);

    if (!decoded) {
        res.writeHead(401, { 'Content-Type': 'application/json; charset=utf-8' });
        res.end(JSON.stringify({ error: '未授权或令牌已过期' }));
        return;
    }

    const userId = decoded.userId;

    // 车辆相关 API
    if (req.method === 'GET' && pathname === '/api/vehicles') {
        const vehicles = data.vehicles.filter(v => v.user_id === userId).map(v => ({
            id: v.id,
            name: v.name,
            batteryCapacity: v.battery_capacity,
            fuelCapacity: v.fuel_capacity,
            created_at: v.created_at
        }));
        res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
        res.end(JSON.stringify(vehicles));
        return;
    }

    if (req.method === 'POST' && pathname === '/api/vehicles') {
        try {
            const { name, batteryCapacity, fuelCapacity } = await parseRequestBody(req);
            
            const newVehicle = {
                id: generateId(),
                user_id: userId,
                name,
                battery_capacity: batteryCapacity,
                fuel_capacity: fuelCapacity,
                created_at: new Date().toISOString()
            };
            data.vehicles.push(newVehicle);
            saveData();
            
            res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
            res.end(JSON.stringify({ success: true, message: '车辆添加成功' }));
        } catch (error) {
            console.error('[添加车辆失败]', error);
            res.writeHead(500, { 'Content-Type': 'application/json; charset=utf-8' });
            res.end(JSON.stringify({ error: '添加车辆失败' }));
        }
        return;
    }

    if (req.method === 'DELETE' && pathname.match(/^\/api\/vehicles\/.+$/)) {
        try {
            const vehicleId = pathname.split('/')[3];
            const hasRecords = data.records.some(r => r.vehicle_id === vehicleId);
            
            if (hasRecords) {
                res.writeHead(400, { 'Content-Type': 'application/json; charset=utf-8' });
                res.end(JSON.stringify({ error: '该车辆有记录，无法删除' }));
                return;
            }
            
            data.vehicles = data.vehicles.filter(v => v.id !== vehicleId);
            saveData();
            
            res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
            res.end(JSON.stringify({ success: true, message: '车辆删除成功' }));
        } catch (error) {
            res.writeHead(500, { 'Content-Type': 'application/json; charset=utf-8' });
            res.end(JSON.stringify({ error: '删除车辆失败' }));
        }
        return;
    }

    // 记录相关 API
    if (req.method === 'GET' && pathname === '/api/records') {
        const records = data.records.filter(r => r.user_id === userId).sort((a, b) => new Date(b.date) - new Date(a.date))
            .map(r => ({
                id: r.id,
                vehicleId: r.vehicle_id,
                date: r.date,
                type: r.type,
                fuelType: r.fuel_type,
                amount: r.amount,
                unitPrice: r.unit_price,
                quantity: r.quantity,
                mileage: r.mileage,
                created_at: r.created_at
            }));
        res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
        res.end(JSON.stringify(records));
        return;
    }

    if (req.method === 'GET' && pathname === '/api/records/recent') {
        const records = data.records.filter(r => r.user_id === userId)
            .sort((a, b) => new Date(b.date) - new Date(a.date))
            .slice(0, 5);
        res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
        res.end(JSON.stringify(records));
        return;
    }

    if (req.method === 'POST' && pathname === '/api/records') {
        try {
            const { vehicleId, date, type, fuelType, amount, unitPrice, quantity, mileage } = await parseRequestBody(req);
            
            const newRecord = {
                id: generateId(),
                user_id: userId,
                vehicle_id: vehicleId,
                date,
                type,
                fuel_type: fuelType,
                amount,
                unit_price: unitPrice,
                quantity,
                mileage,
                created_at: new Date().toISOString()
            };
            data.records.push(newRecord);
            saveData();
            
            console.log(`[添加记录] 用户ID: ${userId}, 类型: ${type}, 金额: ${amount}`);
            
            res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
            res.end(JSON.stringify({ success: true, message: '记录添加成功' }));
        } catch (error) {
            console.error('[添加记录失败]', error);
            res.writeHead(500, { 'Content-Type': 'application/json; charset=utf-8' });
            res.end(JSON.stringify({ error: '添加记录失败' }));
        }
        return;
    }

    if (req.method === 'DELETE' && pathname.match(/^\/api\/records\/.+$/)) {
        try {
            const recordId = pathname.split('/')[3];
            data.records = data.records.filter(r => r.id !== recordId);
            saveData();

            res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
            res.end(JSON.stringify({ success: true, message: '记录删除成功' }));
        } catch (error) {
            res.writeHead(500, { 'Content-Type': 'application/json; charset=utf-8' });
            res.end(JSON.stringify({ error: '删除记录失败' }));
        }
        return;
    }

    if (req.method === 'PUT' && pathname.match(/^\/api\/records\/.+$/)) {
        try {
            const recordId = pathname.split('/')[3];
            const { vehicleId, date, type, fuelType, amount, unitPrice, quantity, mileage } = await parseRequestBody(req);
            
            const recordIndex = data.records.findIndex(r => r.id === recordId);
            if (recordIndex === -1) {
                res.writeHead(404, { 'Content-Type': 'application/json; charset=utf-8' });
                res.end(JSON.stringify({ error: '记录不存在' }));
                return;
            }

            data.records[recordIndex] = {
                ...data.records[recordIndex],
                vehicle_id: vehicleId,
                date,
                type,
                fuel_type: fuelType,
                amount,
                unit_price: unitPrice,
                quantity,
                mileage
            };
            saveData();
            
            console.log(`[更新记录] 记录ID: ${recordId}, 类型: ${type}, 金额: ${amount}`);
            
            res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
            res.end(JSON.stringify({ success: true, message: '记录更新成功' }));
        } catch (error) {
            console.error('[更新记录失败]', error);
            res.writeHead(500, { 'Content-Type': 'application/json; charset=utf-8' });
            res.end(JSON.stringify({ error: '更新记录失败' }));
        }
        return;
    }

    if (req.method === 'DELETE' && pathname === '/api/data/all') {
        try {
            data.records = data.records.filter(r => r.user_id !== userId);
            data.vehicles = data.vehicles.filter(v => v.user_id !== userId);
            // 不清除设置,保留用户设置
            saveData();

            res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
            res.end(JSON.stringify({ success: true, message: '所有数据已清空' }));
        } catch (error) {
            console.error('[清空数据失败]', error);
            res.writeHead(500, { 'Content-Type': 'application/json; charset=utf-8' });
            res.end(JSON.stringify({ error: '清空数据失败' }));
        }
        return;
    }

    // 清空所有数据 (包括所有用户的数据和账号)
    if (req.method === 'DELETE' && pathname === '/api/data/clear-all') {
        try {
            data = {
                users: [],
                vehicles: [],
                records: [],
                settings: []
            };
            saveData();

            console.log('[清空所有数据] 已清除所有用户数据');

            res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
            res.end(JSON.stringify({ success: true, message: '所有数据已彻底清空' }));
        } catch (error) {
            console.error('[清空所有数据失败]', error);
            res.writeHead(500, { 'Content-Type': 'application/json; charset=utf-8' });
            res.end(JSON.stringify({ error: '清空失败' }));
        }
        return;
    }

    // 清空所有测试数据 (保留账号和设置,只清除车辆和记录)
    if (req.method === 'DELETE' && pathname === '/api/data/clear-test-data') {
        try {
            const userCount = data.users.length;
            const vehicleCount = data.vehicles.length;
            const recordCount = data.records.length;

            data.vehicles = [];
            data.records = [];
            saveData();

            console.log(`[清空测试数据] 已清除 ${vehicleCount} 辆车, ${recordCount} 条记录 (保留 ${userCount} 个账号)`);

            res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
            res.end(JSON.stringify({ success: true, message: `已清除 ${vehicleCount} 辆车和 ${recordCount} 条记录` }));
        } catch (error) {
            console.error('[清空测试数据失败]', error);
            res.writeHead(500, { 'Content-Type': 'application/json; charset=utf-8' });
            res.end(JSON.stringify({ error: '清空失败' }));
        }
        return;
    }

    // 设置相关 API
    if (req.method === 'GET' && pathname === '/api/settings') {
        let settings = data.settings.find(s => s.user_id === userId);
        if (!settings) {
            settings = {
                id: generateId(),
                user_id: userId,
                electricity_price: 0.58,
                fuel_price: 7.8
            };
            data.settings.push(settings);
            saveData();
        }
        res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
        res.end(JSON.stringify({ electricityPrice: settings.electricity_price || 0.58, fuelPrice: settings.fuel_price || 7.8 }));
        return;
    }

    if (req.method === 'PUT' && pathname === '/api/settings') {
        try {
            const { electricityPrice, fuelPrice } = await parseRequestBody(req);
            
            let settings = data.settings.find(s => s.user_id === userId);
            if (settings) {
                settings.electricity_price = electricityPrice;
                settings.fuel_price = fuelPrice;
            } else {
                settings = {
                    id: generateId(),
                    user_id: userId,
                    electricity_price: electricityPrice,
                    fuel_price: fuelPrice
                };
                data.settings.push(settings);
            }
            saveData();
            
            res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
            res.end(JSON.stringify({ success: true, message: '设置保存成功' }));
        } catch (error) {
            res.writeHead(500, { 'Content-Type': 'application/json; charset=utf-8' });
            res.end(JSON.stringify({ error: '保存设置失败' }));
        }
        return;
    }

    // 404
    res.writeHead(404, { 'Content-Type': 'application/json; charset=utf-8' });
    res.end(JSON.stringify({ error: '未找到' }));
});

server.listen(PORT, '0.0.0.0', () => {
    console.log('========================================');
    console.log('  新能源汽车能耗管理系统');
    console.log('  带认证版本（零依赖）');
    console.log('========================================');
    console.log();
    console.log('✓ 服务器已启动');
    console.log('✓ 数据文件: data.json');
    console.log();
    console.log('========================================');
    console.log('  访问地址');
    console.log('========================================');
    console.log('  本地访问:');
    console.log('  http://localhost:' + PORT + '/index.html');
    console.log();
    console.log('  局域网访问:');
    console.log('  http://[本机IP]:' + PORT + '/index.html');
    console.log();
    console.log('  外网访问 (花生壳):');
    console.log('  http://3qa7625986tu.vicp.fun:' + PORT + '/index.html');
    console.log('========================================');
    console.log();
});

// 优雅关闭
process.on('SIGINT', () => {
    saveData();
    console.log('\n数据已保存');
    process.exit(0);
});
