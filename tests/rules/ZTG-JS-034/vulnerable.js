import { verifyToken } from './auth.js';

app.use('/api', verifyToken);
const sockets = new WebSocketServer({ server });
sockets.on('connection', (socket) => {
  socket.on('message', (data) => saveScore(JSON.parse(data)));
});
