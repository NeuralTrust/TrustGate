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

// 0003 serves the reads that page one tenant's records by arrival:
// WHERE tenant_id = $1 AND (created_at, trace_id) > ($2, $3)
// ORDER BY created_at, trace_id LIMIT n. Without it each page scans the table.
func init() {
	register(Migration{
		ID:         "0003",
		Name:       "trustgate_data_tenant_created_index",
		UpSQL:      `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_trustgate_data_tenant_created ON trustgate_data (tenant_id, created_at, trace_id)`,
		DownSQL:    `DROP INDEX CONCURRENTLY IF EXISTS idx_trustgate_data_tenant_created`,
		Concurrent: true,
		Index:      "idx_trustgate_data_tenant_created",
	})
}
