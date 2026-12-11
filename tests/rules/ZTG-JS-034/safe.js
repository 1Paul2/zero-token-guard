import { verifyToken, userOf } from './auth.js';

app.use('/api', verifyToken);
const sockets = new WebSocketServer({ server });
sockets.on('connection', (socket, request) => {
  const user = userOf(request.headers.cookie);
  if (!user) return socket.close();
  socket.on('message', (data) => saveScore(user, JSON.parse(data)));
});
