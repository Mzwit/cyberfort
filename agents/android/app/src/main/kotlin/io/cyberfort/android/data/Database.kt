package io.cyberfort.android.data

import android.content.Context
import androidx.room.Dao
import androidx.room.Database
import androidx.room.Entity
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.PrimaryKey
import androidx.room.Query
import androidx.room.Room
import androidx.room.RoomDatabase
import androidx.room.Upsert
import kotlinx.coroutines.flow.Flow

/** Durable outbox: results are queued locally and uploaded with retry, so nothing is lost offline. */
@Entity(tableName = "outbox")
data class OutboxItem(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val kind: String,          // scan | events | network_events | inventory
    val json: String,
    val attempts: Int = 0,
    val nextAttemptAt: Long = 0,
    val lastError: String? = null,
)

/** Latest assessment of each installed app, shown in the Apps screen. */
@Entity(tableName = "app_assessments")
data class AppAssessmentEntity(
    @PrimaryKey val packageName: String,
    val label: String,
    val versionName: String?,
    val verdict: String,
    val riskLevel: String,
    val findingsJson: String,
    val assessedAt: Long,
    val userAllowed: Boolean = false,
)

@Dao
interface OutboxDao {
    @Insert(onConflict = OnConflictStrategy.ABORT)
    suspend fun add(item: OutboxItem): Long

    @Query("SELECT * FROM outbox WHERE nextAttemptAt <= :now ORDER BY id LIMIT :limit")
    suspend fun due(now: Long, limit: Int = 50): List<OutboxItem>

    @Query("DELETE FROM outbox WHERE id = :id")
    suspend fun delete(id: Long)

    @Query("UPDATE outbox SET attempts = attempts + 1, nextAttemptAt = :next, lastError = :error WHERE id = :id")
    suspend fun deferred(id: Long, next: Long, error: String?)

    @Query("SELECT COUNT(*) FROM outbox")
    fun pending(): Flow<Int>
}

@Dao
interface AssessmentDao {
    @Upsert
    suspend fun upsert(items: List<AppAssessmentEntity>)

    @Query("SELECT * FROM app_assessments ORDER BY CASE riskLevel WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END, label")
    fun all(): Flow<List<AppAssessmentEntity>>

    @Query("DELETE FROM app_assessments WHERE packageName NOT IN (:installed)")
    suspend fun retainOnly(installed: List<String>)

    @Query("UPDATE app_assessments SET userAllowed = :allowed WHERE packageName = :pkg")
    suspend fun setAllowed(pkg: String, allowed: Boolean)
}

@Database(entities = [OutboxItem::class, AppAssessmentEntity::class], version = 1, exportSchema = false)
abstract class AppDatabase : RoomDatabase() {
    abstract fun outbox(): OutboxDao
    abstract fun assessments(): AssessmentDao

    companion object {
        @Volatile private var instance: AppDatabase? = null
        fun get(context: Context): AppDatabase = instance ?: synchronized(this) {
            instance ?: Room.databaseBuilder(context.applicationContext, AppDatabase::class.java, "cyberfort.db").build().also { instance = it }
        }
    }
}
