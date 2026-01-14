package decode

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"reflect"
	"testing"
)

func TestDecodeExtendedKey(t *testing.T) {
	tests := []struct {
		name    string
		xpub    string
		want    *ExtendedKey
		wantErr bool
	}{
		{
			// BIP32 Test Vector 1, path: m
			name: "m",
			xpub: "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8",
			want: &ExtendedKey{
				Version:           0x0488b21e,
				Depth:             0x00,
				ParentFingerprint: [4]byte{0x00, 0x00, 0x00, 0x00},
				ChildNumber:       0x00000000,
				ChainCode: mustBytes32(t,
					"873dff81c02f525623fd1fe5167eac3a"+
						"55a049de3d314bb42ee227ffed37d508",
				),
				PublicKey: mustBytes33(t,
					"0339a36013301597daef41fbe593a02c"+
						"c513d0b55527ec2df1050e2e8ff49c85c2",
				),
			},
		},
		{
			// BIP32 Test Vector 1, path: m/0'
			name: "m/0H",
			xpub: "xpub68Gmy5EdvgibQVfPdqkBBCHxA5htiqg55crXYuXoQRKfDBFA1WEjWgP6LHhwBZeNK1VTsfTFUHCdrfp1bgwQ9xv5ski8PX9rL2dZXvgGDnw",
			want: &ExtendedKey{
				Version:           0x0488b21e,
				Depth:             0x01,
				ParentFingerprint: [4]byte{0x34, 0x42, 0x19, 0x3e},
				ChildNumber:       0x80000000,
				ChainCode: mustBytes32(
					t,
					"47fdacbd0f1097043b78c63c20c34ef4"+
						"ed9a111d980047ad16282c7ae6236141",
				),
				PublicKey: mustBytes33(
					t,
					"035a784662a4a20a65bf6aab9ae98a6c"+
						"068a81c52e4b032c0fb5400c706cfccc56",
				),
			},
		},
		{
			// BIP32 Test Vector 1, path: m/0'/1
			name: "m/0H/1",
			xpub: "xpub6ASuArnXKPbfEwhqN6e3mwBcDTgzisQN1wXN9BJcM47sSikHjJf3UFHKkNAWbWMiGj7Wf5uMash7SyYq527Hqck2AxYysAA7xmALppuCkwQ",
			want: &ExtendedKey{
				Version:           0x0488b21e,
				Depth:             0x02,
				ParentFingerprint: [4]byte{0x5c, 0x1b, 0xd6, 0x48},
				ChildNumber:       0x00000001,
				ChainCode: mustBytes32(
					t,
					"2a7857631386ba23dacac34180dd1983"+
						"734e444fdbf774041578e9b6adb37c19",
				),
				PublicKey: mustBytes33(
					t,
					"03501e454bf00751f24b1b489aa92521"+
						"5d66af2234e3891c3b21a52bedb3cd711c",
				),
			},
		},
		{
			// BIP32 Test Vector 1, path: m/0'/1/2'
			name: "m/0H/1/2H",
			xpub: "xpub6D4BDPcP2GT577Vvch3R8wDkScZWzQzMMUm3PWbmWvVJrZwQY4VUNgqFJPMM3No2dFDFGTsxxpG5uJh7n7epu4trkrX7x7DogT5Uv6fcLW5",
			want: &ExtendedKey{
				Version:           0x0488b21e,
				Depth:             0x03,
				ParentFingerprint: [4]byte{0xbe, 0xf5, 0xa2, 0xf9},
				ChildNumber:       0x80000002,
				ChainCode: mustBytes32(
					t,
					"04466b9cc8e161e966409ca52986c584"+
						"f07e9dc81f735db683c3ff6ec7b1503f",
				),
				PublicKey: mustBytes33(
					t,
					"0357bfe1e341d01c69fe5654309956cb"+
						"ea516822fba8a601743a012a7896ee8dc2",
				),
			},
		},
		{
			// BIP32 Test Vector 1, path: m/0'/1/2'/2
			name: "m/0H/1/2H/2",
			xpub: "xpub6FHa3pjLCk84BayeJxFW2SP4XRrFd1JYnxeLeU8EqN3vDfZmbqBqaGJAyiLjTAwm6ZLRQUMv1ZACTj37sR62cfN7fe5JnJ7dh8zL4fiyLHV",
			want: &ExtendedKey{
				Version:           0x0488b21e,
				Depth:             0x04,
				ParentFingerprint: [4]byte{0xee, 0x7a, 0xb9, 0x0c},
				ChildNumber:       0x00000002,
				ChainCode: mustBytes32(
					t,
					"cfb71883f01676f587d023cc53a35bc7"+
						"f88f724b1f8c2892ac1275ac822a3edd",
				),
				PublicKey: mustBytes33(
					t,
					"02e8445082a72f29b75ca48748a914df"+
						"60622a609cacfce8ed0e35804560741d29",
				),
			},
		},
		{
			// BIP32 Test Vector 1, path: m/0'/1/2'/2/1000000000
			name: "m/0H/1/2H/2/1000000000",
			xpub: "xpub6H1LXWLaKsWFhvm6RVpEL9P4KfRZSW7abD2ttkWP3SSQvnyA8FSVqNTEcYFgJS2UaFcxupHiYkro49S8yGasTvXEYBVPamhGW6cFJodrTHy",
			want: &ExtendedKey{
				Version:           0x0488b21e,
				Depth:             0x05,
				ParentFingerprint: [4]byte{0xd8, 0x80, 0xd7, 0xd8},
				ChildNumber:       0x3b9aca00, // 1,000,000,000
				ChainCode: mustBytes32(
					t,
					"c783e67b921d2beb8f6b389cc646d726"+
						"3b4145701dadd2161548a8b078e65e9e",
				),
				PublicKey: mustBytes33(
					t,
					"022a471424da5e657499d1ff51cb43c4"+
						"7481a03b1e77f951fe64cec9f5a48f7011",
				),
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := DecodeExtendedKey(tt.xpub)
			if (err != nil) != tt.wantErr {
				t.Fatalf("DecodeExtendedKey() error = %v, wantErr %v", err, tt.wantErr)
			}
			if tt.wantErr {
				return
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("DecodeExtendedKey() = %v, want %v", got, tt.want)
			}
			b, err := json.MarshalIndent(got, "", "\t")
			if err != nil {
				t.Error(err)
			}
			fmt.Println(string(b))
		})
	}
}

func TestDecodeBase58Check(t *testing.T) {
	type args struct {
		xpub string
	}
	tests := []struct {
		name                 string
		args                 args
		wantPayload          []byte
		wantProvidedChecksum []byte
		wantErr              bool
	}{
		// TODO: Add test cases.
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gotPayload, gotProvidedChecksum, err := DecodeBase58Check(tt.args.xpub)
			if (err != nil) != tt.wantErr {
				t.Fatalf("DecodeBase58Check() error = %v, wantErr %v", err, tt.wantErr)
			}
			if tt.wantErr {
				return
			}
			if !reflect.DeepEqual(gotPayload, tt.wantPayload) {
				t.Errorf("DecodeBase58Check() gotPayload = %v, want %v", gotPayload, tt.wantPayload)
			}
			if !reflect.DeepEqual(gotProvidedChecksum, tt.wantProvidedChecksum) {
				t.Errorf("DecodeBase58Check() gotProvidedChecksum = %v, want %v", gotProvidedChecksum, tt.wantProvidedChecksum)
			}
		})
	}
}

func Test_computeChecksum(t *testing.T) {
	type args struct {
		data []byte
	}
	tests := []struct {
		name string
		args args
		want [4]byte
	}{
		// TODO: Add test cases.
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := computeChecksum(tt.args.data); !reflect.DeepEqual(got, tt.want) {
				t.Errorf("computeChecksum() = %v, want %v", got, tt.want)
			}
		})
	}
}

func Test_doubleSha256Hash(t *testing.T) {
	type args struct {
		payload []byte
	}
	tests := []struct {
		name string
		args args
		want [32]byte
	}{
		// TODO: Add test cases.
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := doubleSha256Hash(tt.args.payload); !reflect.DeepEqual(got, tt.want) {
				t.Errorf("doubleSha256Hash() = %v, want %v", got, tt.want)
			}
		})
	}
}

func mustBytes32(t *testing.T, s string) [32]byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Error(err)
	}
	if len(b) != 32 {
		t.Fatalf("mustBytes32: wrong length")
	}
	var out [32]byte
	copy(out[:], b)
	return out
}

func mustBytes33(t *testing.T, s string) [33]byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Error(err)
	}
	if len(b) != 33 {
		t.Fatalf("mustBytes33: wrong length")
	}
	var out [33]byte
	copy(out[:], b)
	return out
}
