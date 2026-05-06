package main

import (
	"crypto/dsa"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/md5"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"fmt"
)

func genRSA() {
	priv, _ := rsa.GenerateKey(rand.Reader, 2048)
	_ = priv
}

func genECDSA() {
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	_ = priv
}

func genDSA() {
	params := new(dsa.Parameters)
	dsa.GenerateParameters(params, rand.Reader, dsa.L1024N160)
}

func hashes() {
	h1 := sha1.Sum([]byte("data"))
	h2 := md5.Sum([]byte("data"))
	fmt.Println(h1, h2)
}

func main() {
	genRSA()
	genECDSA()
	genDSA()
	hashes()
}
