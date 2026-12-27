use async_trait::async_trait;
use hbb_common::{log, ResultType};
use sqlx::{
    sqlite::SqliteConnectOptions, ConnectOptions, Connection, Error as SqlxError, Row,
    SqliteConnection,
};
use std::{ops::DerefMut, str::FromStr};
//use sqlx::postgres::PgPoolOptions;
//use sqlx::mysql::MySqlPoolOptions;

type Pool = deadpool::managed::Pool<DbPool>;

pub struct DbPool {
    url: String,
}

#[async_trait]
impl deadpool::managed::Manager for DbPool {
    type Type = SqliteConnection;
    type Error = SqlxError;
    async fn create(&self) -> Result<SqliteConnection, SqlxError> {
        let opt =
            SqliteConnectOptions::from_str(&self.url)?.log_statements(log::LevelFilter::Debug);
        SqliteConnection::connect_with(&opt).await
    }
    async fn recycle(
        &self,
        obj: &mut SqliteConnection,
    ) -> deadpool::managed::RecycleResult<SqlxError> {
        Ok(obj.ping().await?)
    }
}

#[derive(Clone)]
pub struct Database {
    pool: Pool,
}

#[derive(Default)]
pub struct Peer {
    pub guid: Vec<u8>,
    pub id: String,
    pub uuid: Vec<u8>,
    pub pk: Vec<u8>,
    pub user: Option<Vec<u8>>,
    pub info: String,
    pub status: Option<i64>,
}

impl Database {
    pub async fn new(url: &str) -> ResultType<Database> {
        if !std::path::Path::new(url).exists() {
            std::fs::File::create(url).ok();
        }
        let n: usize = std::env::var("MAX_DATABASE_CONNECTIONS")
            .unwrap_or_else(|_| "1".to_owned())
            .parse()
            .unwrap_or(1);
        log::debug!("MAX_DATABASE_CONNECTIONS={}", n);
        let pool = Pool::new(
            DbPool {
                url: url.to_owned(),
            },
            n,
        );
        let _ = pool.get().await?; // test
        let db = Database { pool };
        db.create_tables().await?;
        Ok(db)
    }

    async fn create_tables(&self) -> ResultType<()> {
        sqlx::raw_sql(
            "
            create table if not exists peer (
                guid blob primary key not null,
                id varchar(100) not null,
                uuid blob not null,
                pk blob not null,
                created_at datetime not null default(current_timestamp),
                user blob,
                status tinyint,
                note varchar(300),
                info text not null
            ) without rowid;
            create unique index if not exists index_peer_id on peer (id);
            create index if not exists index_peer_user on peer (user);
            create index if not exists index_peer_created_at on peer (created_at);
            create index if not exists index_peer_status on peer (status);
        ",
        )
        .execute(self.pool.get().await?.deref_mut())
        .await?;
        Ok(())
    }

    pub async fn get_peer(&self, id: &str) -> ResultType<Option<Peer>> {
        Ok(
            sqlx::query("select guid, id, uuid, pk, user, status, info from peer where id = ?")
                .bind(id)
                .try_map(|row: sqlx::sqlite::SqliteRow| {
                    Ok(Peer {
                        guid: row.try_get("guid")?,
                        id: row.try_get("id")?,
                        uuid: row.try_get("uuid")?,
                        pk: row.try_get("pk")?,
                        user: row.try_get("user")?,
                        status: row.try_get("status")?,
                        info: row.try_get("info")?,
                    })
                })
                .fetch_optional(self.pool.get().await?.deref_mut())
                .await?,
        )
    }

    pub async fn insert_peer(
        &self,
        id: &str,
        uuid: &[u8],
        pk: &[u8],
        info: &str,
    ) -> ResultType<Vec<u8>> {
        let guid = uuid::Uuid::new_v4().as_bytes().to_vec();
        sqlx::query("insert into peer(guid, id, uuid, pk, info) values(?, ?, ?, ?, ?)")
            .bind(guid.as_slice())
            .bind(id)
            .bind(uuid)
            .bind(pk)
            .bind(info)
            .execute(self.pool.get().await?.deref_mut())
            .await?;
        Ok(guid)
    }

    pub async fn update_pk(
        &self,
        guid: &Vec<u8>,
        id: &str,
        pk: &[u8],
        info: &str,
    ) -> ResultType<()> {
        sqlx::query("update peer set id=?, pk=?, info=? where guid=?")
            .bind(id)
            .bind(pk)
            .bind(info)
            .bind(guid.as_slice())
            .execute(self.pool.get().await?.deref_mut())
            .await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use hbb_common::tokio;
    #[test]
    fn test_insert() {
        insert();
    }

    #[tokio::main(flavor = "multi_thread")]
    async fn insert() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("test.sqlite3");
        let db = super::Database::new(path.to_str().unwrap()).await.unwrap();
        let mut jobs = vec![];
        for i in 0..10000 {
            let cloned = db.clone();
            let id = i.to_string();
            let a = tokio::spawn(async move {
                let empty_vec = Vec::new();
                cloned
                    .insert_peer(&id, &empty_vec, &empty_vec, "")
                    .await
                    .unwrap();
            });
            jobs.push(a);
        }
        for i in 0..10000 {
            let cloned = db.clone();
            let id = i.to_string();
            let a = tokio::spawn(async move {
                cloned.get_peer(&id).await.unwrap();
            });
            jobs.push(a);
        }
        for result in hbb_common::futures::future::join_all(jobs).await {
            result.unwrap();
        }
    }

    #[tokio::test]
    async fn registration_survives_reopen_and_key_change() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("db_v2.sqlite3");
        let path = path.to_str().unwrap();
        let db = super::Database::new(path).await.unwrap();
        let guid = db
            .insert_peer("alpha", b"uuid", b"old", "info")
            .await
            .unwrap();
        assert!(db.insert_peer("alpha", b"x", b"y", "").await.is_err());
        sqlx::query("update peer set status = 2, user = ? where id = ?")
            .bind(b"owner".as_slice())
            .bind("alpha")
            .execute(&mut *db.pool.get().await.unwrap())
            .await
            .unwrap();
        drop(db);
        let db = super::Database::new(path).await.unwrap();
        db.update_pk(&guid, "alpha'2", b"new", "changed")
            .await
            .unwrap();
        assert!(db.get_peer("alpha").await.unwrap().is_none());
        let peer = db.get_peer("alpha'2").await.unwrap().unwrap();
        assert_eq!(peer.guid, guid);
        assert_eq!(peer.uuid, b"uuid");
        assert_eq!(peer.pk, b"new");
        assert_eq!(peer.status, Some(2));
        assert_eq!(peer.user.as_deref(), Some(b"owner".as_slice()));
        assert_eq!(peer.info, "changed");
    }
}
