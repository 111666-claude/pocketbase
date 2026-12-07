package migrations

import (
	"github.com/pocketbase/pocketbase/core"
)

func init() {
	core.SystemMigrations.Register(func(txApp core.App) error {
		return txApp.Save(core.NewServiceTokensCollection())
	}, func(txApp core.App) error {
		if _, err := txApp.DB().NewQuery(
			"DELETE FROM {{_collections}} WHERE [[name]] = {:name}",
		).Bind(map[string]any{"name": core.ServiceTokensCollectionName}).Execute(); err != nil {
			return err
		}

		_, err := txApp.DB().DropTable(core.ServiceTokensCollectionName).Execute()

		return err
	})
}
