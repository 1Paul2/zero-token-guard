package main

func store(user *User, password string) {
	sum := sha256.Sum256([]byte(password))
	user.Hash = hex.EncodeToString(sum[:])
}
