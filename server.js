const express = require('express');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const cors = require('cors');
const path = require('path');

const app = express();
const PORT = 3000;

// 中间件
app.use(cors());
app.use(express.json());
app.use(express.static('public'));

// JWT 密钥
const JWT_SECRET = 'lab_equipment_system_secret_key_2024';

// 内存数据库
const memoryDB = {
  users: [
    {
      id: 1,
      username: 'admin',
      email: 'admin@lab.edu',
      password: 'admin123',
      role: 'admin',
      first_name: '系统',
      last_name: '管理员',
      created_at: new Date()
    },
    {
      id: 2,
      username: 'teacher1',
      email: 'teacher1@lab.edu',
      password: 'teacher123',
      role: 'teacher',
      first_name: '张',
      last_name: '老师',
      created_at: new Date()
    },
    {
      id: 3,
      username: 'student1',
      email: 'student1@lab.edu',
      password: 'student123',
      role: 'student',
      first_name: '李',
      last_name: '学生',
      created_at: new Date()
    },
    {
      id: 4,
      username: 'professor1',
      email: 'prof1@lab.edu',
      password: 'password',
      role: 'teacher',
      first_name: 'John',
      last_name: 'Professor',
      created_at: new Date()
    }
  ],
  equipment: [
    {
      id: 1,
      name: '数字显微镜',
      type: 'microscope',
      status: 'available',
      location: '生物实验室',
      specifications: '1000倍放大，数字成像',
      next_available: new Date(),
      created_by: 1,
      created_at: new Date()
    },
    {
      id: 2,
      name: '高速离心机',
      type: 'centrifuge',
      status: 'in-use',
      location: '化学实验室',
      specifications: '最大6000 RPM，温度控制',
      next_available: new Date(Date.now() + 2 * 60 * 60 * 1000),
      created_by: 1,
      created_at: new Date()
    },
    {
      id: 3,
      name: 'UV-Vis光谱仪',
      type: 'spectrometer',
      status: 'available',
      location: '物理实验室',
      specifications: '200-800 nm波长范围',
      next_available: new Date(),
      created_by: 1,
      created_at: new Date()
    },
    {
      id: 4,
      name: 'PCR热循环仪',
      type: 'incubator',
      status: 'maintenance',
      location: '基因实验室',
      specifications: '96孔板，温度梯度',
      next_available: new Date(Date.now() + 24 * 60 * 60 * 1000),
      created_by: 1,
      created_at: new Date()
    },
    {
      id: 5,
      name: '电子显微镜',
      type: 'microscope',
      status: 'available',
      location: '高级实验室',
      specifications: '50000倍放大，高分辨率',
      next_available: new Date(),
      created_by: 1,
      created_at: new Date()
    },
    {
      id: 6,
      name: '微量离心机',
      type: 'centrifuge',
      status: 'available',
      location: '生物化学实验室',
      specifications: '紧凑设计，高速旋转',
      next_available: new Date(),
      created_by: 1,
      created_at: new Date()
    }
  ],
  bookings: [
    {
      id: 1,
      user_id: 2,
      equipment_id: 2,
      start_time: new Date(Date.now() - 1 * 60 * 60 * 1000),
      end_time: new Date(Date.now() + 1 * 60 * 60 * 1000),
      status: 'approved',
      purpose: '蛋白质分离实验',
      created_at: new Date(Date.now() - 2 * 60 * 60 * 1000)
    },
    {
      id: 2,
      user_id: 3,
      equipment_id: 1,
      start_time: new Date(Date.now() + 3 * 60 * 60 * 1000),
      end_time: new Date(Date.now() + 5 * 60 * 60 * 1000),
      status: 'pending',
      purpose: '细胞观察实验',
      created_at: new Date(Date.now() - 1 * 60 * 60 * 1000)
    }
  ]
};

// 简单的密码验证函数
const verifyPassword = (inputPassword, storedPassword) => {
  return inputPassword === storedPassword;
};

// 认证中间件
const authenticateToken = (req, res, next) => {
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.split(' ')[1];

  if (!token) {
    return res.status(401).json({ error: '访问令牌必填' });
  }

  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    req.user = decoded;
    next();
  } catch (error) {
    return res.status(403).json({ error: '无效令牌' });
  }
};

// 页面路由
app.get('/', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'login-complete.html'));
});

app.get('/dashboard', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'dashboard.html'));
});

app.get('/equipment', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'equipment.html'));
});

// API 路由

// 用户认证
app.post('/api/register', async (req, res) => {
  try {
    const { username, email, password, role, firstName, lastName } = req.body;

    if (!username || !email || !password || !role) {
      return res.status(400).json({ error: '所有字段都是必填的' });
    }

    const existingUser = memoryDB.users.find(u => u.username === username || u.email === email);
    if (existingUser) {
      return res.status(400).json({ error: '用户名或邮箱已存在' });
    }

    const newUser = {
      id: memoryDB.users.length + 1,
      username,
      email,
      password: password,
      role,
      first_name: firstName,
      last_name: lastName,
      created_at: new Date()
    };

    memoryDB.users.push(newUser);

    const token = jwt.sign(
      { userId: newUser.id, username, role },
      JWT_SECRET,
      { expiresIn: '24h' }
    );

    res.status(201).json({
      message: '用户注册成功',
      token,
      user: {
        id: newUser.id,
        username,
        email,
        role,
        firstName,
        lastName
      }
    });

  } catch (error) {
    console.error('注册错误:', error);
    res.status(500).json({ error: '服务器内部错误' });
  }
});

app.post('/api/login', async (req, res) => {
  try {
    const { username, password, role } = req.body;

    if (!username || !password) {
      return res.status(400).json({ error: '用户名和密码是必填的' });
    }

    const user = memoryDB.users.find(u => u.username === username);
    
    if (!user) {
      return res.status(401).json({ error: '无效的用户名或密码' });
    }

    if (role && user.role !== role) {
      return res.status(401).json({ error: '角色不匹配' });
    }

    if (!verifyPassword(password, user.password)) {
      return res.status(401).json({ error: '无效的用户名或密码' });
    }

    const token = jwt.sign(
      { userId: user.id, username: user.username, role: user.role },
      JWT_SECRET,
      { expiresIn: '24h' }
    );

    res.json({
      message: '登录成功',
      token,
      user: {
        id: user.id,
        username: user.username,
        email: user.email,
        role: user.role,
        firstName: user.first_name,
        lastName: user.last_name
      }
    });

  } catch (error) {
    console.error('登录错误:', error);
    res.status(500).json({ error: '服务器内部错误' });
  }
});

// 设备管理
app.get('/api/equipment/types', authenticateToken, (req, res) => {
  try {
    const types = [
      { value: 'microscope', label: '显微镜', icon: 'microscope' },
      { value: 'centrifuge', label: '离心机', icon: 'redo' },
      { value: 'spectrometer', label: '光谱仪', icon: 'chart-line' },
      { value: 'incubator', label: '培养箱', icon: 'temperature-high' },
      { value: 'analyzer', label: '分析仪', icon: 'vial' },
      { value: 'chromatograph', label: '色谱仪', icon: 'wave-square' },
      { value: 'pcr', label: 'PCR仪', icon: 'thermometer' },
      { value: 'balance', label: '天平', icon: 'balance-scale' }
    ];
    res.json({ types });
  } catch (error) {
    console.error('获取设备类型错误:', error);
    res.status(500).json({ error: '服务器内部错误' });
  }
});

app.get('/api/equipment', authenticateToken, (req, res) => {
  try {
    const { search, type, status, sort = 'name' } = req.query;
    
    let equipment = [...memoryDB.equipment];

    equipment = equipment.map(item => ({
      ...item,
      created_by_name: memoryDB.users.find(u => u.id === item.created_by)?.username || '系统'
    }));

    if (search) {
      equipment = equipment.filter(e => 
        e.name.toLowerCase().includes(search.toLowerCase()) || 
        e.location.toLowerCase().includes(search.toLowerCase())
      );
    }

    if (type) {
      equipment = equipment.filter(e => e.type === type);
    }

    if (status) {
      equipment = equipment.filter(e => e.status === status);
    }

    const sortOptions = {
      'name': (a, b) => a.name.localeCompare(b.name),
      'type': (a, b) => a.type.localeCompare(b.type),
      'status': (a, b) => a.status.localeCompare(b.status),
      'location': (a, b) => a.location.localeCompare(b.location)
    };
    
    equipment.sort(sortOptions[sort] || sortOptions.name);

    res.json({
      equipment,
      total: equipment.length
    });

  } catch (error) {
    console.error('获取设备列表错误:', error);
    res.status(500).json({ error: '服务器内部错误' });
  }
});
// 在现有的API路由后面添加以下代码：

// 获取所有预约（管理员功能）
app.get('/api/admin/bookings', authenticateToken, (req, res) => {
  try {
    const user = req.user;

    // 只有管理员和教师可以查看所有预约
    if (user.role !== 'admin' && user.role !== 'teacher') {
      return res.status(403).json({ error: '权限不足' });
    }

    const allBookings = memoryDB.bookings.map(booking => {
      const equipment = memoryDB.equipment.find(e => e.id === booking.equipment_id);
      const bookingUser = memoryDB.users.find(u => u.id === booking.user_id);
      return {
        ...booking,
        equipment_name: equipment?.name || '未知设备',
        equipment_type: equipment?.type || 'unknown',
        user_name: bookingUser?.username || '未知用户',
        user_email: bookingUser?.email || '未知邮箱'
      };
    }).sort((a, b) => new Date(b.created_at) - new Date(a.created_at));

    res.json({ bookings: allBookings });

  } catch (error) {
    console.error('获取所有预约错误:', error);
    res.status(500).json({ error: '服务器内部错误' });
  }
});

// 管理员创建用户账户
app.post('/api/admin/users', authenticateToken, async (req, res) => {
  try {
    const { username, email, password, role, firstName, lastName } = req.body;
    const currentUser = req.user;

    // 只有管理员可以创建用户
    if (currentUser.role !== 'admin') {
      return res.status(403).json({ error: '权限不足' });
    }

    if (!username || !email || !password || !role) {
      return res.status(400).json({ error: '所有字段都是必填的' });
    }
// 在 server.js 中找到管理员创建用户的API，确保没有限制创建管理员角色
app.post('/api/admin/users', authenticateToken, async (req, res) => {
  try {
      const { username, email, password, role, firstName, lastName } = req.body;
      const currentUser = req.user;

      // 只有管理员可以创建用户
      if (currentUser.role !== 'admin') {
          return res.status(403).json({ error: '权限不足' });
      }

      if (!username || !email || !password || !role) {
          return res.status(400).json({ error: '所有字段都是必填的' });
      }

      // 检查用户是否已存在
      const existingUser = memoryDB.users.find(u => u.username === username || u.email === email);
      if (existingUser) {
          return res.status(400).json({ error: '用户名或邮箱已存在' });
      }

      // 允许创建所有角色，包括管理员
      const validRoles = ['admin', 'teacher', 'student'];
      if (!validRoles.includes(role)) {
          return res.status(400).json({ error: '无效的角色' });
      }

      // 创建新用户
      const newUser = {
          id: memoryDB.users.length + 1,
          username,
          email,
          password: password,
          role,
          first_name: firstName,
          last_name: lastName,
          created_by: currentUser.userId,
          created_at: new Date()
      };

      memoryDB.users.push(newUser);

      res.status(201).json({
          message: '用户创建成功',
          user: {
              id: newUser.id,
              username,
              email,
              role,
              firstName,
              lastName,
              createdAt: newUser.created_at
          }
      });

  } catch (error) {
      console.error('创建用户错误:', error);
      res.status(500).json({ error: '服务器内部错误' });
  }
});
    // 检查用户是否已存在
    const existingUser = memoryDB.users.find(u => u.username === username || u.email === email);
    if (existingUser) {
      return res.status(400).json({ error: '用户名或邮箱已存在' });
    }

    // 创建新用户
    const newUser = {
      id: memoryDB.users.length + 1,
      username,
      email,
      password: password,
      role,
      first_name: firstName,
      last_name: lastName,
      created_by: currentUser.userId,
      created_at: new Date()
    };

    memoryDB.users.push(newUser);

    res.status(201).json({
      message: '用户创建成功',
      user: {
        id: newUser.id,
        username,
        email,
        role,
        firstName,
        lastName,
        createdAt: newUser.created_at
      }
    });

  } catch (error) {
    console.error('创建用户错误:', error);
    res.status(500).json({ error: '服务器内部错误' });
  }
});

// 更新预约状态（管理员功能）
app.put('/api/admin/bookings/:id/status', authenticateToken, (req, res) => {
  try {
    const { id } = req.params;
    const { status } = req.body;
    const user = req.user;

    // 只有管理员和教师可以更新预约状态
    if (user.role !== 'admin' && user.role !== 'teacher') {
      return res.status(403).json({ error: '权限不足' });
    }

    const validStatuses = ['pending', 'approved', 'rejected', 'completed'];
    if (!validStatuses.includes(status)) {
      return res.status(400).json({ error: '无效的状态' });
    }

    const bookingIndex = memoryDB.bookings.findIndex(b => b.id == id);
    
    if (bookingIndex === -1) {
      return res.status(404).json({ error: '预约未找到' });
    }

    const oldStatus = memoryDB.bookings[bookingIndex].status;
    memoryDB.bookings[bookingIndex].status = status;

    // 如果状态变为已批准，更新设备状态
    if (status === 'approved' && oldStatus !== 'approved') {
      const equipment = memoryDB.equipment.find(e => e.id === memoryDB.bookings[bookingIndex].equipment_id);
      if (equipment) {
        equipment.status = 'in-use';
        equipment.next_available = new Date(memoryDB.bookings[bookingIndex].end_time);
      }
    }

    // 如果状态变为已完成或拒绝，且设备正在使用，恢复设备状态
    if ((status === 'completed' || status === 'rejected') && oldStatus === 'approved') {
      const equipment = memoryDB.equipment.find(e => e.id === memoryDB.bookings[bookingIndex].equipment_id);
      if (equipment) {
        // 检查该设备是否有其他已批准的预约
        const otherApprovedBookings = memoryDB.bookings.filter(b => 
          b.equipment_id === equipment.id && 
          b.id !== parseInt(id) && 
          b.status === 'approved'
        );
        
        if (otherApprovedBookings.length === 0) {
          equipment.status = 'available';
          equipment.next_available = new Date();
        }
      }
    }

    res.json({
      message: '预约状态更新成功',
      booking: memoryDB.bookings[bookingIndex]
    });

  } catch (error) {
    console.error('更新预约状态错误:', error);
    res.status(500).json({ error: '服务器内部错误' });
  }
});

// 删除设备（确保这个API存在且正确）
app.delete('/api/equipment/:id', authenticateToken, (req, res) => {
  try {
    const { id } = req.params;
    const user = req.user;

    // 只有管理员可以删除设备
    if (user.role !== 'admin') {
      return res.status(403).json({ error: '权限不足，只有管理员可以删除设备' });
    }

    const equipmentIndex = memoryDB.equipment.findIndex(e => e.id == id);
    
    if (equipmentIndex === -1) {
      return res.status(404).json({ error: '设备未找到' });
    }

    // 检查设备是否有相关预约
    const relatedBookings = memoryDB.bookings.filter(b => 
      b.equipment_id == id && 
      (b.status === 'pending' || b.status === 'approved')
    );

    if (relatedBookings.length > 0) {
      return res.status(400).json({ error: '该设备有未完成的预约，无法删除' });
    }

    // 删除设备
    const deletedEquipment = memoryDB.equipment.splice(equipmentIndex, 1)[0];

    res.json({
      message: '设备删除成功',
      equipment: deletedEquipment
    });

  } catch (error) {
    console.error('删除设备错误:', error);
    res.status(500).json({ error: '服务器内部错误' });
  }
});
app.get('/api/equipment/:id', authenticateToken, (req, res) => {
  try {
    const { id } = req.params;

    const equipment = memoryDB.equipment.find(e => e.id == id);
    
    if (!equipment) {
      return res.status(404).json({ error: '设备未找到' });
    }

    const equipmentWithCreator = {
      ...equipment,
      created_by_name: memoryDB.users.find(u => u.id === equipment.created_by)?.username || '系统'
    };

    res.json(equipmentWithCreator);

  } catch (error) {
    console.error('获取设备详情错误:', error);
    res.status(500).json({ error: '服务器内部错误' });
  }
});

app.post('/api/equipment', authenticateToken, async (req, res) => {
  try {
    const { name, type, location, specifications, status } = req.body;
    const userId = req.user.userId;

    if (req.user.role !== 'admin' && req.user.role !== 'teacher') {
      return res.status(403).json({ error: '权限不足' });
    }

    if (!name || !type || !location) {
      return res.status(400).json({ error: '设备名称、类型和位置是必填的' });
    }

    const newEquipment = {
      id: memoryDB.equipment.length + 1,
      name,
      type,
      location,
      specifications: specifications || '',
      status: status || 'available',
      next_available: new Date(),
      created_by: userId,
      created_at: new Date()
    };

    memoryDB.equipment.push(newEquipment);

    res.status(201).json({
      message: '设备添加成功',
      equipment: newEquipment
    });

  } catch (error) {
    console.error('添加设备错误:', error);
    res.status(500).json({ error: '服务器内部错误' });
  }
});

app.put('/api/equipment/:id', authenticateToken, (req, res) => {
  try {
    const { id } = req.params;
    const { name, type, location, specifications, status } = req.body;

    if (req.user.role !== 'admin' && req.user.role !== 'teacher') {
      return res.status(403).json({ error: '权限不足' });
    }

    const equipmentIndex = memoryDB.equipment.findIndex(e => e.id == id);
    
    if (equipmentIndex === -1) {
      return res.status(404).json({ error: '设备未找到' });
    }

    memoryDB.equipment[equipmentIndex] = {
      ...memoryDB.equipment[equipmentIndex],
      name: name || memoryDB.equipment[equipmentIndex].name,
      type: type || memoryDB.equipment[equipmentIndex].type,
      location: location || memoryDB.equipment[equipmentIndex].location,
      specifications: specifications || memoryDB.equipment[equipmentIndex].specifications,
      status: status || memoryDB.equipment[equipmentIndex].status,
      updated_at: new Date()
    };

    res.json({
      message: '设备更新成功',
      equipment: memoryDB.equipment[equipmentIndex]
    });

  } catch (error) {
    console.error('更新设备错误:', error);
    res.status(500).json({ error: '服务器内部错误' });
  }
});

app.delete('/api/equipment/:id', authenticateToken, (req, res) => {
  try {
    const { id } = req.params;

    if (req.user.role !== 'admin') {
      return res.status(403).json({ error: '权限不足，只有管理员可以删除设备' });
    }

    const equipmentIndex = memoryDB.equipment.findIndex(e => e.id == id);
    
    if (equipmentIndex === -1) {
      return res.status(404).json({ error: '设备未找到' });
    }

    const relatedBookings = memoryDB.bookings.filter(b => b.equipment_id == id && b.status !== 'completed' && b.status !== 'cancelled');
    if (relatedBookings.length > 0) {
      return res.status(400).json({ error: '该设备有未完成的预约，无法删除' });
    }

    const deletedEquipment = memoryDB.equipment.splice(equipmentIndex, 1)[0];

    res.json({
      message: '设备删除成功',
      equipment: deletedEquipment
    });

  } catch (error) {
    console.error('删除设备错误:', error);
    res.status(500).json({ error: '服务器内部错误' });
  }
});

app.put('/api/equipment/:id/maintenance', authenticateToken, (req, res) => {
  try {
    const { id } = req.params;
    const { maintenanceReason, estimatedDuration } = req.body;

    if (req.user.role !== 'admin' && req.user.role !== 'teacher') {
      return res.status(403).json({ error: '权限不足' });
    }

    const equipmentIndex = memoryDB.equipment.findIndex(e => e.id == id);
    
    if (equipmentIndex === -1) {
      return res.status(404).json({ error: '设备未找到' });
    }

    const maintenanceEnd = new Date();
    maintenanceEnd.setHours(maintenanceEnd.getHours() + (estimatedDuration || 24));

    memoryDB.equipment[equipmentIndex].status = 'maintenance';
    memoryDB.equipment[equipmentIndex].next_available = maintenanceEnd;
    memoryDB.equipment[equipmentIndex].maintenance_reason = maintenanceReason;
    memoryDB.equipment[equipmentIndex].maintenance_start = new Date();
    memoryDB.equipment[equipmentIndex].updated_at = new Date();

    res.json({
      message: '设备已设置为维护状态',
      equipment: memoryDB.equipment[equipmentIndex]
    });

  } catch (error) {
    console.error('设备维护设置错误:', error);
    res.status(500).json({ error: '服务器内部错误' });
  }
});

app.put('/api/equipment/:id/complete-maintenance', authenticateToken, (req, res) => {
  try {
    const { id } = req.params;

    if (req.user.role !== 'admin' && req.user.role !== 'teacher') {
      return res.status(403).json({ error: '权限不足' });
    }

    const equipmentIndex = memoryDB.equipment.findIndex(e => e.id == id);
    
    if (equipmentIndex === -1) {
      return res.status(404).json({ error: '设备未找到' });
    }

    if (memoryDB.equipment[equipmentIndex].status !== 'maintenance') {
      return res.status(400).json({ error: '设备不在维护状态' });
    }

    memoryDB.equipment[equipmentIndex].status = 'available';
    memoryDB.equipment[equipmentIndex].next_available = new Date();
    memoryDB.equipment[equipmentIndex].maintenance_end = new Date();
    memoryDB.equipment[equipmentIndex].updated_at = new Date();
    
    res.json({
      message: '设备维护完成',
      equipment: memoryDB.equipment[equipmentIndex]
    });

  } catch (error) {
    console.error('完成设备维护错误:', error);
    res.status(500).json({ error: '服务器内部错误' });
  }
});

app.put('/api/equipment/:id/return', authenticateToken, (req, res) => {
  try {
    const { id } = req.params;
    const user = req.user;

    if (user.role !== 'admin' && user.role !== 'teacher') {
      return res.status(403).json({ error: '权限不足' });
    }

    const equipment = memoryDB.equipment.find(e => e.id == id);
    
    if (!equipment) {
      return res.status(404).json({ error: '设备未找到' });
    }

    equipment.status = 'available';
    equipment.next_available = new Date();

    res.json({
      message: '设备退换成功',
      equipment: equipment
    });

  } catch (error) {
    console.error('设备退换错误:', error);
    res.status(500).json({ error: '服务器内部错误' });
  }
});

// 预约管理
app.post('/api/bookings', authenticateToken, (req, res) => {
  try {
    const { equipmentId, startTime, endTime, purpose } = req.body;
    const userId = req.user.userId;

    if (!equipmentId || !startTime || !endTime) {
      return res.status(400).json({ error: '设备ID、开始时间和结束时间是必填的' });
    }

    const equipment = memoryDB.equipment.find(e => e.id == equipmentId);
    if (!equipment) {
      return res.status(404).json({ error: '设备未找到' });
    }

    if (equipment.status !== 'available') {
      return res.status(400).json({ error: '设备当前不可用' });
    }

    const newBooking = {
      id: memoryDB.bookings.length + 1,
      user_id: userId,
      equipment_id: parseInt(equipmentId),
      start_time: new Date(startTime),
      end_time: new Date(endTime),
      status: 'pending',
      purpose: purpose || '',
      created_at: new Date()
    };

    memoryDB.bookings.push(newBooking);

    equipment.status = 'in-use';
    equipment.next_available = new Date(endTime);

    res.status(201).json({
      message: '设备预约成功',
      bookingId: newBooking.id
    });

  } catch (error) {
    console.error('预约设备错误:', error);
    res.status(500).json({ error: '服务器内部错误' });
  }
});

app.get('/api/my-bookings', authenticateToken, (req, res) => {
  try {
    const userId = req.user.userId;

    const userBookings = memoryDB.bookings
      .filter(b => b.user_id == userId)
      .map(booking => {
        const equipment = memoryDB.equipment.find(e => e.id === booking.equipment_id);
        return {
          ...booking,
          equipment_name: equipment?.name || '未知设备',
          equipment_type: equipment?.type || 'unknown'
        };
      })
      .sort((a, b) => new Date(b.created_at) - new Date(a.created_at));

    res.json({ bookings: userBookings });

  } catch (error) {
    console.error('获取用户预约错误:', error);
    res.status(500).json({ error: '服务器内部错误' });
  }
});

app.put('/api/bookings/:id/cancel', authenticateToken, (req, res) => {
  try {
    const { id } = req.params;
    const userId = req.user.userId;

    const bookingIndex = memoryDB.bookings.findIndex(b => b.id == id && b.user_id == userId);
    
    if (bookingIndex === -1) {
      return res.status(404).json({ error: '预约未找到' });
    }

    const booking = memoryDB.bookings[bookingIndex];
    
    if (booking.status !== 'pending' && booking.status !== 'approved') {
      return res.status(400).json({ error: '该预约无法取消' });
    }

    memoryDB.bookings[bookingIndex].status = 'cancelled';
    
    const equipment = memoryDB.equipment.find(e => e.id === booking.equipment_id);
    if (equipment && equipment.status === 'in-use') {
      const otherActiveBookings = memoryDB.bookings.filter(b => 
        b.equipment_id === booking.equipment_id && 
        b.id !== booking.id && 
        (b.status === 'pending' || b.status === 'approved')
      );
      
      if (otherActiveBookings.length === 0) {
        equipment.status = 'available';
        equipment.next_available = new Date();
      }
    }

    res.json({
      message: '预约取消成功',
      booking: memoryDB.bookings[bookingIndex]
    });

  } catch (error) {
    console.error('取消预约错误:', error);
    res.status(500).json({ error: '服务器内部错误' });
  }
});

app.delete('/api/bookings/:id', authenticateToken, (req, res) => {
  try {
    const { id } = req.params;
    const user = req.user;

    if (user.role !== 'admin' && user.role !== 'teacher') {
      return res.status(403).json({ error: '权限不足' });
    }

    const bookingIndex = memoryDB.bookings.findIndex(b => b.id == id);
    
    if (bookingIndex === -1) {
      return res.status(404).json({ error: '预约未找到' });
    }

    const deletedBooking = memoryDB.bookings.splice(bookingIndex, 1)[0];
    
    res.json({
      message: '预约删除成功',
      booking: deletedBooking
    });

  } catch (error) {
    console.error('删除预约错误:', error);
    res.status(500).json({ error: '服务器内部错误' });
  }
});

// 管理员功能
app.get('/api/users', authenticateToken, (req, res) => {
  try {
    const user = req.user;

    if (user.role !== 'admin') {
      return res.status(403).json({ error: '权限不足' });
    }

    const users = memoryDB.users.map(u => ({
      id: u.id,
      username: u.username,
      email: u.email,
      role: u.role,
      firstName: u.first_name,
      lastName: u.last_name,
      status: 'active',
      createdAt: u.created_at
    }));

    res.json({ users });

  } catch (error) {
    console.error('获取用户列表错误:', error);
    res.status(500).json({ error: '服务器内部错误' });
  }
});

app.delete('/api/users/:id', authenticateToken, (req, res) => {
  try {
    const { id } = req.params;
    const currentUser = req.user;

    if (currentUser.role !== 'admin') {
      return res.status(403).json({ error: '权限不足' });
    }

    if (parseInt(id) === currentUser.userId) {
      return res.status(400).json({ error: '不能删除自己的账户' });
    }

    const userIndex = memoryDB.users.findIndex(u => u.id == id);
    
    if (userIndex === -1) {
      return res.status(404).json({ error: '用户未找到' });
    }

    const userBookings = memoryDB.bookings.filter(b => 
      b.user_id == id && 
      (b.status === 'pending' || b.status === 'approved')
    );

    if (userBookings.length > 0) {
      return res.status(400).json({ 
        error: '该用户有未完成的预约，无法删除' 
      });
    }

    const deletedUser = memoryDB.users.splice(userIndex, 1)[0];

    res.json({
      message: '用户删除成功',
      user: {
        id: deletedUser.id,
        username: deletedUser.username,
        email: deletedUser.email
      }
    });

  } catch (error) {
    console.error('删除用户错误:', error);
    res.status(500).json({ error: '服务器内部错误' });
  }
});

app.put('/api/users/:id/role', authenticateToken, (req, res) => {
  try {
    const { id } = req.params;
    const { role } = req.body;
    const currentUser = req.user;

    if (currentUser.role !== 'admin') {
      return res.status(403).json({ error: '权限不足' });
    }

    const validRoles = ['admin', 'teacher', 'student'];
    if (!validRoles.includes(role)) {
      return res.status(400).json({ error: '无效的角色' });
    }

    const userIndex = memoryDB.users.findIndex(u => u.id == id);
    
    if (userIndex === -1) {
      return res.status(404).json({ error: '用户未找到' });
    }

    if (parseInt(id) === currentUser.userId) {
      return res.status(400).json({ error: '不能修改自己的角色' });
    }

    memoryDB.users[userIndex].role = role;

    res.json({
      message: '用户角色更新成功',
      user: {
        id: memoryDB.users[userIndex].id,
        username: memoryDB.users[userIndex].username,
        role: memoryDB.users[userIndex].role
      }
    });

  } catch (error) {
    console.error('更新用户角色错误:', error);
    res.status(500).json({ error: '服务器内部错误' });
  }
});

app.get('/api/admin/stats', authenticateToken, (req, res) => {
  try {
    const user = req.user;

    if (user.role !== 'admin' && user.role !== 'teacher') {
      return res.status(403).json({ error: '权限不足' });
    }

    const stats = {
      equipment: {
        total: memoryDB.equipment.length,
        available: memoryDB.equipment.filter(e => e.status === 'available').length,
        inUse: memoryDB.equipment.filter(e => e.status === 'in-use').length,
        maintenance: memoryDB.equipment.filter(e => e.status === 'maintenance').length
      },
      users: {
        total: memoryDB.users.length,
        admins: memoryDB.users.filter(u => u.role === 'admin').length,
        teachers: memoryDB.users.filter(u => u.role === 'teacher').length,
        students: memoryDB.users.filter(u => u.role === 'student').length
      },
      bookings: {
        total: memoryDB.bookings.length,
        pending: memoryDB.bookings.filter(b => b.status === 'pending').length,
        approved: memoryDB.bookings.filter(b => b.status === 'approved').length,
        completed: memoryDB.bookings.filter(b => b.status === 'completed').length,
        cancelled: memoryDB.bookings.filter(b => b.status === 'cancelled').length
      }
    };

    res.json({ stats });

  } catch (error) {
    console.error('获取统计数据错误:', error);
    res.status(500).json({ error: '服务器内部错误' });
  }
});

app.get('/api/admin/analytics', authenticateToken, (req, res) => {
  try {
    const user = req.user;

    if (user.role !== 'admin' && user.role !== 'teacher') {
      return res.status(403).json({ error: '权限不足' });
    }

    const equipmentByType = {};
    memoryDB.equipment.forEach(e => {
      equipmentByType[e.type] = (equipmentByType[e.type] || 0) + 1;
    });

    const monthlyBookings = {
      labels: ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'],
      data: [65, 59, 80, 81, 56, 55, 40, 45, 60, 75, 80, 85]
    };

    const equipmentUsage = {};
    memoryDB.bookings.forEach(b => {
      const equipment = memoryDB.equipment.find(e => e.id === b.equipment_id);
      if (equipment) {
        equipmentUsage[equipment.name] = (equipmentUsage[equipment.name] || 0) + 1;
      }
    });

    const popularEquipment = Object.entries(equipmentUsage)
      .sort((a, b) => b[1] - a[1])
      .slice(0, 5)
      .map(([name, count]) => ({ name, count }));

    res.json({
      equipmentByType,
      monthlyBookings,
      popularEquipment,
      equipmentStatus: {
        available: memoryDB.equipment.filter(e => e.status === 'available').length,
        inUse: memoryDB.equipment.filter(e => e.status === 'in-use').length,
        maintenance: memoryDB.equipment.filter(e => e.status === 'maintenance').length
      }
    });

  } catch (error) {
    console.error('获取分析数据错误:', error);
    res.status(500).json({ error: '服务器内部错误' });
  }
});

app.get('/api/admin/bookings', authenticateToken, (req, res) => {
  try {
    const user = req.user;

    if (user.role !== 'admin' && user.role !== 'teacher') {
      return res.status(403).json({ error: '权限不足' });
    }

    const allBookings = memoryDB.bookings.map(booking => {
      const equipment = memoryDB.equipment.find(e => e.id === booking.equipment_id);
      const user = memoryDB.users.find(u => u.id === booking.user_id);
      return {
        ...booking,
        equipment_name: equipment?.name || '未知设备',
        equipment_type: equipment?.type || 'unknown',
        user_name: user?.username || '未知用户',
        user_email: user?.email || '未知邮箱'
      };
    }).sort((a, b) => new Date(b.created_at) - new Date(a.created_at));

    res.json({ bookings: allBookings });

  } catch (error) {
    console.error('获取所有预约错误:', error);
    res.status(500).json({ error: '服务器内部错误' });
  }
});

app.put('/api/admin/bookings/:id/status', authenticateToken, (req, res) => {
  try {
    const { id } = req.params;
    const { status } = req.body;
    const user = req.user;

    if (user.role !== 'admin' && user.role !== 'teacher') {
      return res.status(403).json({ error: '权限不足' });
    }

    const validStatuses = ['pending', 'approved', 'rejected', 'completed'];
    if (!validStatuses.includes(status)) {
      return res.status(400).json({ error: '无效的状态' });
    }

    const bookingIndex = memoryDB.bookings.findIndex(b => b.id == id);
    
    if (bookingIndex === -1) {
      return res.status(404).json({ error: '预约未找到' });
    }

    const oldStatus = memoryDB.bookings[bookingIndex].status;
    memoryDB.bookings[bookingIndex].status = status;

    if (status === 'approved' || status === 'completed') {
      const equipment = memoryDB.equipment.find(e => e.id === memoryDB.bookings[bookingIndex].equipment_id);
      if (equipment) {
        if (status === 'approved') {
          equipment.status = 'in-use';
          equipment.next_available = new Date(memoryDB.bookings[bookingIndex].end_time);
        } else if (status === 'completed') {
          equipment.status = 'available';
          equipment.next_available = new Date();
        }
      }
    }

    res.json({
      message: '预约状态更新成功',
      booking: memoryDB.bookings[bookingIndex]
    });

  } catch (error) {
    console.error('更新预约状态错误:', error);
    res.status(500).json({ error: '服务器内部错误' });
  }
});

// 系统功能
app.get('/api/equipment/stats', authenticateToken, (req, res) => {
  try {
    const total = memoryDB.equipment.length;
    const available = memoryDB.equipment.filter(e => e.status === 'available').length;
    const inUse = memoryDB.equipment.filter(e => e.status === 'in-use').length;
    const maintenance = memoryDB.equipment.filter(e => e.status === 'maintenance').length;

    res.json({
      total,
      available,
      inUse,
      maintenance,
      availabilityRate: total > 0 ? ((available / total) * 100).toFixed(1) : '0.0'
    });

  } catch (error) {
    console.error('获取统计错误:', error);
    res.status(500).json({ error: '服务器内部错误' });
  }
});

app.get('/api/health', (req, res) => {
  res.json({ 
    status: 'OK', 
    mode: 'memory',
    database: 'Using memory storage',
    timestamp: new Date().toISOString(),
    stats: {
      users: memoryDB.users.length,
      equipment: memoryDB.equipment.length,
      bookings: memoryDB.bookings.length
    }
  });
});

// 启动服务器
app.listen(PORT, () => {
  console.log('🚀 实验室设备管理系统启动成功!');
  console.log('📊 系统信息:');
  console.log(`   - 端口: ${PORT}`);
  console.log(`   - 模式: 内存模式 (无需MySQL)`);
  console.log(`   - 访问地址: http://localhost:${PORT}`);
  console.log('🔑 测试账号:');
  console.log(`   - 管理员: admin / admin123`);
  console.log(`   - 教师: teacher1 / teacher123`);
  console.log(`   - 学生: student1 / student123`);
  console.log(`   - 教授: professor1 / password (teacher角色)`);
  console.log('📈 初始数据:');
  console.log(`   - 用户: ${memoryDB.users.length} 个`);
  console.log(`   - 设备: ${memoryDB.equipment.length} 台`);
  console.log(`   - 预约: ${memoryDB.bookings.length} 条`);
  console.log('🌐 页面路由:');
  console.log(`   - 登录页: http://localhost:${PORT}/`);
  console.log(`   - 仪表板: http://localhost:${PORT}/dashboard`);
  console.log(`   - 设备目录: http://localhost:${PORT}/equipment`);
});