package main

import (
	"encoding/json"
	"flag"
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

var filePath string

func init() {
	flag.StringVar(&filePath, "file", "", "Specify a file path")
}

func main() {
	flag.Parse()
	var xPub string
	if filePath == "" {
		if len(os.Args) > 1 {
			xPub = os.Args[1]
		} else {
			fmt.Println("Error: File path is required")
			os.Exit(1)
		}
	} else {
		xpubData := getDataFromJSONFile()
		xPub = xpubData.Xpub
	}

	res, err := decode.DecodeExtendedKey(xPub)
	if err != nil {
		log.Fatal(err)
	}

	err = print(res)
	if err != nil {
		log.Fatal(err)
	}
}

func getDataFromJSONFile() *xKeyData {
	file, err := os.Open(filePath)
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
	return xpubData
}

func print(in *decode.ExtendedKey) error {
	b, err := json.MarshalIndent(in, "", "\t")
	if err != nil {
		return err
	}
	fmt.Println(string(b))
	return nil
}
