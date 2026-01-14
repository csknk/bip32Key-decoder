package main

import (
	"encoding/json"
	"fmt"
	"log"
	"os"

	"bip32Key-decoder/libs/decode"
)

type xKeyData struct {
	Xpub             string `json:"xpub"`
	Index            int    `json:"index"`
	FreshAddressPath string `json:"fresh_address_path"`
	ID               string `json:"id"`
	BlockHeight      uint64 `json:"block_height"`
}

func main() {
	file, err := os.Open("../input.json")
	if err != nil {
		log.Fatal(err)
	}

	defer func() {
		if err = file.Close(); err != nil {
			log.Fatal(err)
		}
	}()
	decoder := json.NewDecoder(file)
	xpubData := &xKeyData{}
	if err = decoder.Decode(xpubData); err != nil {
		log.Fatal(err)
	}

	res, err := decode.DecodeExtendedKey(xpubData.Xpub)
	if err != nil {
		log.Fatal(err)
	}

	err = print(res)
	if err != nil {
		log.Fatal(err)
	}
}

func print(in *decode.ExtendedKey) error {
	b, err := json.MarshalIndent(in, "", "\t")
	if err != nil {
		return err
	}
	fmt.Println(string(b))
	return nil
}
