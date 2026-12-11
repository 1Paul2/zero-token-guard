const router = express.Router();

router.put('/profile', requireAuth, updateProfile);
router.delete('/posts/:id', requireAuth, deletePost);
