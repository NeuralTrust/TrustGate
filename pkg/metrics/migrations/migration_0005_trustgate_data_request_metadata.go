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

package migrations

// requestMetadataLockTimeout bounds how long each ALTER waits for its lock.
// Every exporter insert takes a lock on the table, so an ALTER queued behind a
// long transaction would queue every later insert behind it; failing fast lets
// the exporter build retry.
const requestMetadataLockTimeout = `SET LOCAL lock_timeout = '5s';
`

// A constant default keeps each ALTER metadata-only on a large table.
func init() {
	register(Migration{
		ID:   "0005",
		Name: "trustgate_data_request_metadata",
		UpSQL: requestMetadataLockTimeout + `ALTER TABLE trustgate_data ADD COLUMN IF NOT EXISTS gateway_mcp_host TEXT NOT NULL DEFAULT '';
ALTER TABLE trustgate_data ADD COLUMN IF NOT EXISTS url_path TEXT NOT NULL DEFAULT '';
ALTER TABLE trustgate_data ADD COLUMN IF NOT EXISTS consumer_id TEXT NOT NULL DEFAULT '';
ALTER TABLE trustgate_data ADD COLUMN IF NOT EXISTS consumer_name TEXT NOT NULL DEFAULT '';
ALTER TABLE trustgate_data ADD COLUMN IF NOT EXISTS principal_method TEXT NOT NULL DEFAULT '';
ALTER TABLE trustgate_data ADD COLUMN IF NOT EXISTS key_kind TEXT NOT NULL DEFAULT '';
ALTER TABLE trustgate_data ADD COLUMN IF NOT EXISTS http_status INTEGER NOT NULL DEFAULT 0;`,
		DownSQL: requestMetadataLockTimeout + `ALTER TABLE trustgate_data DROP COLUMN IF EXISTS http_status;
ALTER TABLE trustgate_data DROP COLUMN IF EXISTS key_kind;
ALTER TABLE trustgate_data DROP COLUMN IF EXISTS principal_method;
ALTER TABLE trustgate_data DROP COLUMN IF EXISTS consumer_name;
ALTER TABLE trustgate_data DROP COLUMN IF EXISTS consumer_id;
ALTER TABLE trustgate_data DROP COLUMN IF EXISTS url_path;
ALTER TABLE trustgate_data DROP COLUMN IF EXISTS gateway_mcp_host;`,
	})
}
