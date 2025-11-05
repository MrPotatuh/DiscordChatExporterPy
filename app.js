const express = require('express');
const mysql = require('mysql2');
const bcrypt = require('bcrypt');  // Para hashear contraseñas
const session = require('express-session');  // Para manejar sesiones

const app = express();

// Configurar el motor de vistas para EJS
app.set('view engine', 'ejs');
app.set('views', './views');  // Carpeta donde están tus archivos .ejs

// Servir archivos estáticos desde la carpeta 'public'
app.use(express.static('public'));
app.use(express.urlencoded({ extended: true }));  // Para parsear datos del formulario

// Configurar sesiones
app.use(session({
  secret: 'odontologia_unerg202555',  // Cambia esto por una clave segura (e.g., una cadena aleatoria larga)
  resave: false,
  saveUninitialized: false,
  cookie: { secure: false }  // Cambia a true si usas HTTPS en producción
}));

// Crear un pool de conexiones a la base de datos 'odontologia'
const pool = mysql.createPool({
  host: 'localhost',        // Cambia si tu DB no está en localhost
  user: 'root',             // Tu usuario de MySQL
  password: '',             // Tu contraseña (vacía por defecto en XAMPP/WAMP)
  database: 'odontologia',  // Nombre de la base de datos
  waitForConnections: true, // Espera conexiones si el pool está lleno
  connectionLimit: 10,      // Máximo de conexiones en el pool
  queueLimit: 0             // Sin límite en la cola de espera
});

const promisePool = pool.promise();

// Middleware global para pasar datos del usuario a res.locals (disponible en todas las vistas)
app.use(async (req, res, next) => {
  if (req.session.user) {
    try {
      // Consultar datos adicionales del usuario (solo si está logueado)
      const [users] = await promisePool.execute('SELECT * FROM usuarios WHERE ID = ?', [req.session.user.id]);
      if (users.length > 0) {
        const user = users[0];
        res.locals.primerNombre = user.PRIMER_NOMBRE;
        res.locals.primerApellido = user.PRIMER_APELLIDO;
        res.locals.correo = user.CORREO;  // Puede ser null
        res.locals.username = user.USUARIO;
        res.locals.role = user.ROLE;
      }
    } catch (error) {
      console.error('Error al obtener datos del usuario:', error);
    }
  }
  next();
});

// Middleware para verificar si el usuario está logueado
function requireLogin(req, res, next) {
  if (req.session.user) {
    return next();  // Usuario logueado, continúa
  } else {
    return res.redirect('/login');
  }
}

// Middleware para redirigir si ya está logueado (para proteger login/register)
function redirectIfLoggedIn(req, res, next) {
  if (req.session.user) {
    return res.redirect('/');  // Ya está logueado, redirige a la página principal
  } else {
    return next();  // No está logueado, permite acceso
  }
}

// Middleware para verificar rol específico
function requireRole(role) {
  return (req, res, next) => {
    if (req.session.user && req.session.user.role === role) {
      return next();  // Rol correcto, continúa
    } else {
      return res.redirect('/');
    }
  };
}

// Middleware para permitir roles específicos (e.g., USUARIO o ESTUDIANTE)
function requireRoles(roles) {
  return (req, res, next) => {
    if (req.session.user && roles.includes(req.session.user.role)) {
      return next();  // Rol permitido, continúa
    } else {
      return res.status(403).send('Acceso denegado. No tienes permisos para esta página.');
    }
  };
}

// Ruta principal: redirige según el rol o muestra landing page
app.get('/', (req, res) => {
  // Si el usuario está logueado, redirigir según su rol
  if (req.session.user) {
    if (req.session.user.role === 'ADMINISTRADOR') {
      return res.render('admin/index');
    } else if (['USUARIO', 'ESTUDIANTE', 'EGRESAOD'].includes(req.session.user.role)) {
      return res.render('users/index');
    }
  }
  
  // Si no está logueado, mostrar página de bienvenida/landing
  res.render('index');
});

// Rutas alternativas (opcionales, mantienen la funcionalidad anterior)
app.get('/admin', requireLogin, requireRole('ADMINISTRADOR'), (req, res) => {
  res.render('admin/index');
});

app.get('/user', requireLogin, requireRoles(['USUARIO', 'ESTUDIANTE', 'EGRESAOD']), (req, res) => {
  res.render('users/index');
});

// Rutas de autenticación protegidas (no accesibles si ya está logueado)
app.get('/login', redirectIfLoggedIn, (req, res) => {
  res.render('auth/login');
});

app.get('/register', redirectIfLoggedIn, (req, res) => {
  res.render('auth/register');
});

// Ruta POST para registro
app.post('/register', redirectIfLoggedIn, async (req, res) => {
  // Extraer y sanitizar los datos del formulario
  const nacionalidad = req.body.nacionalidad;
  const cedula = req.body.cedula;
  const primer_nombre = req.body.primer_nombre;
  const segundo_nombre = req.body.segundo_nombre || null;  // Convertir undefined a null
  const primer_apellido = req.body.primer_apellido;
  const segundo_apellido = req.body.segundo_apellido || null;  // Convertir undefined a null
  const username = req.body.username;
  const password = req.body.password;
  const role = req.body.role || 'USUARIO';  // Por defecto 'USUARIO'

  try {
    // Verificar si el usuario ya existe
    const [existingUser] = await promisePool.execute('SELECT * FROM usuarios WHERE USUARIO = ?', [username]);
    if (existingUser.length > 0) {
      return res.send('Usuario ya existe. <a href="/register">Volver</a>');
    }

    // Hashear la contraseña
    const hashedPassword = await bcrypt.hash(password, 10);

    // Insertar en la DB
    await promisePool.execute(
      'INSERT INTO usuarios (NACIONALIDAD, CEDULA, USUARIO, PRIMER_NOMBRE, SEGUNDO_NOMBRE, PRIMER_APELLIDO, SEGUNDO_APELLIDO, ROLE, PASSWORD) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)',
      [nacionalidad, cedula, username, primer_nombre, segundo_nombre, primer_apellido, segundo_apellido, role, hashedPassword]
    );

    res.redirect('/login');  // Redirigir a login después del registro
  } catch (error) {
    console.error(error);
    res.send('Error en el registro. <a href="/register">Volver</a>');
  }
});

// Ruta POST para login (redirige siempre a '/')
app.post('/login', redirectIfLoggedIn, async (req, res) => {
  const { username, password } = req.body;

  try {
    // Buscar usuario en la DB
    const [users] = await promisePool.execute('SELECT * FROM usuarios WHERE USUARIO = ?', [username]);
    if (users.length === 0) {
      return res.send('Usuario no encontrado. <a href="/login">Volver</a>');
    }

    const user = users[0];
    // Verificar contraseña
    const isValidPassword = await bcrypt.compare(password, user.PASSWORD);
    if (!isValidPassword) {
      return res.send('Contraseña incorrecta. <a href="/login">Volver</a>');
    }

    // Guardar usuario en la sesión, incluyendo más datos para evitar consultas repetidas
    req.session.user = { 
      id: user.ID, 
      username: user.USUARIO, 
      role: user.ROLE,
      primerNombre: user.PRIMER_NOMBRE,
      primerApellido: user.PRIMER_APELLIDO,
      correo: user.CORREO
    };

    // Redirigir siempre a '/', que se encargará de mostrar la vista correcta
    res.redirect('/');
  } catch (error) {
    console.error(error);
    res.send('Error en el login. <a href="/login">Volver</a>');
  }
});

// Ruta para logout (destruye la sesión)
app.get('/logout', (req, res) => {
  req.session.destroy((err) => {
    if (err) {
      console.error('Error al cerrar sesión:', err);
      return res.send('Error al cerrar sesión.');
    }
    res.redirect('/');  // Redirige a la página principal después de logout
  });
});

app.listen(3000, () => {
  console.log('Servidor encendido, usando el puerto: 3000');
  console.log('Conectando a la base de datos');
});
