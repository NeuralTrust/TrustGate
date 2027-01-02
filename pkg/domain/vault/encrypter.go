// Copyright 2026 NeuralTrust
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package vault

//go:generate mockery --name=Encrypter --dir=. --output=./mocks --filename=vault_encrypter_mock.go --case=underscore --with-expecter
type Encrypter interface {
	Encrypt(plaintext string) (string, error)
	Decrypt(ciphertext string) (string, error)
}

// Reencrypter moves a stored value onto the key new values are encrypted with.
// It reports false for a value that is already under it.
type Reencrypter interface {
	Reencrypt(ciphertext string) (moved string, changed bool, err error)
}
