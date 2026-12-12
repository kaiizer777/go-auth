Remove the default value from the audit log `metadata` TEXT column in the GORM model, so AutoMigrate no longer fails on MySQL, which rejects defaults on TEXT columns.
