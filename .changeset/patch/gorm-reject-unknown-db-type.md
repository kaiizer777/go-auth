Return `autherr.CodeInvalidConfig` from `gormstore.Connect` when `cfg.DatabaseType` is `config.DatabaseTypeMongo` or any unsupported value instead of falling through to PostgreSQL.
