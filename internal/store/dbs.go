package store

import (
	"context"
	"database/sql"
	"errors"
)

// Database engines and statuses.
const (
	EngineMySQL   = "mysql"
	EnginePercona = "percona"

	DBInstalling = "installing"
	DBReady      = "ready"
	DBError      = "error"
)

// DBInstance is the local database server managed by the panel.
type DBInstance struct {
	ID             int64  `json:"id"`
	Engine         string `json:"engine"`
	Version        string `json:"version"`
	Socket         string `json:"socket"`
	Service        string `json:"service"`
	NativePassword bool   `json:"native_password"`
	Status         string `json:"status"`
	LastError      string `json:"last_error,omitempty"`
	CreatedAt      Time   `json:"created_at"`
	UpdatedAt      Time   `json:"updated_at"`
}

// Database is a client database with its owner.
type Database struct {
	ID        int64     `json:"id"`
	UserID    int64     `json:"user_id"`
	Login     string    `json:"login,omitempty"`
	Name      string    `json:"name"`
	Charset   string    `json:"charset"`
	Collation string    `json:"collation"`
	SizeBytes int64     `json:"size_bytes"`
	CreatedAt Time      `json:"created_at"`
	UpdatedAt Time      `json:"updated_at"`
	Users     []*DBUser `json:"users,omitempty"`
	// Missing says that MySQL no longer has the database the panel records
	// (dropped outside the panel). The list measures it; it is not stored.
	Missing bool `json:"missing,omitempty"`
	// Unrecorded are the MySQL accounts (name@host) that hold privileges on
	// the database without a record in the panel, so mp db rm, mp db passwd
	// and the owner's purge leave them alone until mp db adopt records one.
	// The list fills it in for administrators; it is not stored.
	Unrecorded []string `json:"unrecorded_accounts,omitempty"`
	// SiteID is the site of the same account the database belongs to, for
	// the sizes of the site; nil is none. Site is its domain (joined,
	// read-only). The link changes nothing else: a backup of the site
	// still takes every database of its account.
	SiteID *int64 `json:"site_id,omitempty" doc:"The site of the same account the database belongs to (mp db set --site); none when absent"`
	Site   string `json:"site,omitempty" doc:"The domain of that site (read-only)"`
}

// DBUser is a MySQL account bound to a database.
type DBUser struct {
	ID         int64  `json:"id"`
	UserID     int64  `json:"user_id"`
	DatabaseID *int64 `json:"database_id,omitempty"`
	Name       string `json:"name"`
	Host       string `json:"host"`
	AuthPlugin string `json:"auth_plugin"`
	CreatedAt  Time   `json:"created_at"`
}

// GetDBInstance returns the single instance row.
func (d *DB) GetDBInstance(ctx context.Context) (*DBInstance, error) {
	var i DBInstance
	var native int
	var created, updated string
	err := d.sql.QueryRowContext(ctx, `SELECT id, engine, version, socket, service, native_password, status, last_error, created_at, updated_at FROM db_instances ORDER BY id LIMIT 1`).
		Scan(&i.ID, &i.Engine, &i.Version, &i.Socket, &i.Service, &native, &i.Status, &i.LastError, &created, &updated)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	i.NativePassword = native != 0
	i.CreatedAt, i.UpdatedAt = Time(parseTime(created)), Time(parseTime(updated))
	return &i, nil
}

// UpsertDBInstance replaces the instance row.
func (d *DB) UpsertDBInstance(ctx context.Context, i *DBInstance) error {
	ts := now()
	if i.ID == 0 {
		if existing, err := d.GetDBInstance(ctx); err == nil {
			i.ID = existing.ID
		}
	}
	if i.ID == 0 {
		return d.sql.QueryRowContext(ctx, `INSERT INTO db_instances(engine, version, socket, service, native_password, status, last_error, created_at, updated_at) VALUES(?,?,?,?,?,?,?,?,?) RETURNING id`,
			i.Engine, i.Version, i.Socket, i.Service, boolInt(i.NativePassword), i.Status, i.LastError, ts, ts).Scan(&i.ID)
	}
	_, err := d.sql.ExecContext(ctx, `UPDATE db_instances SET engine=?, version=?, socket=?, service=?, native_password=?, status=?, last_error=?, updated_at=? WHERE id=?`,
		i.Engine, i.Version, i.Socket, i.Service, boolInt(i.NativePassword), i.Status, i.LastError, ts, i.ID)
	return err
}

const dbCols = `d.id, d.user_id, u.login, d.name, d.charset, d.collation, d.size_bytes, d.created_at, d.updated_at, d.site_id, COALESCE(s.domain,'')`

// dbFrom joins a database's owner and its site.
const dbFrom = ` FROM databases d JOIN users u ON u.id=d.user_id LEFT JOIN sites s ON s.id=d.site_id`

func scanDatabase(s scanner) (*Database, error) {
	var db Database
	var created, updated string
	var site sql.NullInt64
	if err := s.Scan(&db.ID, &db.UserID, &db.Login, &db.Name, &db.Charset, &db.Collation, &db.SizeBytes, &created, &updated, &site, &db.Site); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	db.CreatedAt, db.UpdatedAt = Time(parseTime(created)), Time(parseTime(updated))
	if site.Valid {
		id := site.Int64
		db.SiteID = &id
	}
	return &db, nil
}

// CreateDatabase inserts a database row.
func (d *DB) CreateDatabase(ctx context.Context, db *Database) error {
	if db.Charset == "" {
		db.Charset = "utf8mb4"
	}
	if db.Collation == "" {
		db.Collation = "utf8mb4_0900_ai_ci"
	}
	ts := now()
	err := d.sql.QueryRowContext(ctx, `INSERT INTO databases(user_id, name, charset, collation, created_at, updated_at) VALUES(?,?,?,?,?,?) RETURNING id`,
		db.UserID, db.Name, db.Charset, db.Collation, ts, ts).Scan(&db.ID)
	if err != nil {
		if isUnique(err) {
			return ErrExists
		}
		return err
	}
	db.CreatedAt = Time(parseTime(ts))
	db.UpdatedAt = db.CreatedAt
	return nil
}

// GetDatabaseByName returns a database with its users.
func (d *DB) GetDatabaseByName(ctx context.Context, name string) (*Database, error) {
	db, err := scanDatabase(d.sql.QueryRowContext(ctx, `SELECT `+dbCols+dbFrom+` WHERE d.name=?`, name))
	if err != nil {
		return nil, err
	}
	db.Users, err = d.ListDBUsers(ctx, db.ID)
	return db, err
}

// ListDatabases returns databases (all or of one user) with their users.
func (d *DB) ListDatabases(ctx context.Context, userID int64) ([]*Database, error) {
	var out []*Database
	var err error
	if userID > 0 {
		out, err = d.queryDatabases(ctx, `SELECT `+dbCols+dbFrom+` WHERE d.user_id=? ORDER BY d.name`, userID)
	} else {
		out, err = d.queryDatabases(ctx, `SELECT `+dbCols+dbFrom+` ORDER BY d.name`)
	}
	if err != nil {
		return nil, err
	}
	for _, db := range out {
		if db.Users, err = d.ListDBUsers(ctx, db.ID); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func (d *DB) queryDatabases(ctx context.Context, query string, args ...any) ([]*Database, error) {
	rows, err := d.sql.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Database
	for rows.Next() {
		db, err := scanDatabase(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, db)
	}
	return out, rows.Err()
}

// ListSiteDatabases returns the databases linked with a site, of one
// account or of all (0), without their accounts: what the sizes of the
// sites need.
func (d *DB) ListSiteDatabases(ctx context.Context, userID int64) ([]*Database, error) {
	if userID > 0 {
		return d.queryDatabases(ctx, `SELECT `+dbCols+dbFrom+` WHERE d.site_id IS NOT NULL AND d.user_id=? ORDER BY d.name`, userID)
	}
	return d.queryDatabases(ctx, `SELECT `+dbCols+dbFrom+` WHERE d.site_id IS NOT NULL ORDER BY d.name`)
}

// ErrOtherAccount is the refusal of a site named for a database that is not
// a site of the database's account.
var ErrOtherAccount = errors.New("the site belongs to another account")

// SetDatabaseSite links the database with a site of its own account, or
// unlinks it (nil). A site of another account is ErrOtherAccount, and so is
// one that is gone meanwhile; a database gone meanwhile is ErrNotFound.
func (d *DB) SetDatabaseSite(ctx context.Context, id int64, siteID *int64) error {
	res, err := d.sql.ExecContext(ctx, `UPDATE databases SET site_id=?, updated_at=? WHERE id=? AND (? IS NULL OR EXISTS (SELECT 1 FROM sites WHERE sites.id=? AND sites.user_id=databases.user_id))`,
		nullInt64Ptr(siteID), now(), id, nullInt64Ptr(siteID), nullInt64Ptr(siteID))
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n > 0 {
		return nil
	}
	var one int
	if err := d.sql.QueryRowContext(ctx, `SELECT 1 FROM databases WHERE id=?`, id).Scan(&one); errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	} else if err != nil {
		return err
	}
	return ErrOtherAccount
}

// SetDatabaseSize records the measured size.
func (d *DB) SetDatabaseSize(ctx context.Context, id, size int64) error {
	_, err := d.sql.ExecContext(ctx, `UPDATE databases SET size_bytes=?, updated_at=? WHERE id=?`, size, now(), id)
	return err
}

// DeleteDatabase removes the row (users cascade) and forgets it as a site's
// CMS database, so a later database of the same name is never taken for it.
func (d *DB) DeleteDatabase(ctx context.Context, id int64) error {
	if _, err := d.sql.ExecContext(ctx, `UPDATE sites SET cms_database='' WHERE (user_id, cms_database) IN (SELECT user_id, name FROM databases WHERE id=?)`, id); err != nil {
		return err
	}
	res, err := d.sql.ExecContext(ctx, `DELETE FROM databases WHERE id=?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// CreateDBUser inserts a MySQL account row.
func (d *DB) CreateDBUser(ctx context.Context, u *DBUser) error {
	if u.Host == "" {
		u.Host = "localhost"
	}
	if u.AuthPlugin == "" {
		u.AuthPlugin = "caching_sha2_password"
	}
	ts := now()
	err := d.sql.QueryRowContext(ctx, `INSERT INTO db_users(user_id, database_id, name, host, auth_plugin, created_at) VALUES(?,?,?,?,?,?) RETURNING id`,
		u.UserID, nullInt64Ptr(u.DatabaseID), u.Name, u.Host, u.AuthPlugin, ts).Scan(&u.ID)
	if err != nil {
		if isUnique(err) {
			return ErrExists
		}
		return err
	}
	u.CreatedAt = Time(parseTime(ts))
	return nil
}

// SetDBUserDatabase puts a MySQL account on record with another database.
func (d *DB) SetDBUserDatabase(ctx context.Context, id, databaseID int64) error {
	_, err := d.sql.ExecContext(ctx, `UPDATE db_users SET database_id=? WHERE id=?`, databaseID, id)
	return err
}

// ListDBUsers returns the accounts of a database.
func (d *DB) ListDBUsers(ctx context.Context, databaseID int64) ([]*DBUser, error) {
	rows, err := d.sql.QueryContext(ctx, `SELECT id, user_id, database_id, name, host, auth_plugin, created_at FROM db_users WHERE database_id=? ORDER BY name, host`, databaseID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*DBUser{}
	for rows.Next() {
		var u DBUser
		var dbid sql.NullInt64
		var created string
		if err := rows.Scan(&u.ID, &u.UserID, &dbid, &u.Name, &u.Host, &u.AuthPlugin, &created); err != nil {
			return nil, err
		}
		if dbid.Valid {
			v := dbid.Int64
			u.DatabaseID = &v
		}
		u.CreatedAt = Time(parseTime(created))
		out = append(out, &u)
	}
	return out, rows.Err()
}

// SetDBUserPlugin records how an account of a database signs in by now.
func (d *DB) SetDBUserPlugin(ctx context.Context, id int64, plugin string) error {
	_, err := d.sql.ExecContext(ctx, `UPDATE db_users SET auth_plugin=? WHERE id=?`, plugin, id)
	return err
}

// DeleteDBUser removes an account row.
func (d *DB) DeleteDBUser(ctx context.Context, id int64) error {
	_, err := d.sql.ExecContext(ctx, `DELETE FROM db_users WHERE id=?`, id)
	return err
}
