const { token } = await login(email, password);
localStorage.setItem('token', token);
