package helpers

import (
	"go-auth-service/utils"
	"log"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

// EnsureIndexes creates the indexes used by per-request lookups. Failures are
// logged, not fatal: the service still works, just slower.
func EnsureIndexes() {
	indexes := map[string][]mongo.IndexModel{
		"auth-session": {
			{Keys: bson.D{{"userEmail", 1}}},
			{Keys: bson.D{{"connections.tokenHash", 1}}},
			{Keys: bson.D{{"connections.refreshTokenHash", 1}}},
			{Keys: bson.D{{"connections.sessionId", 1}}},
		},
		"used-refresh-token": {
			{Keys: bson.D{{"tokenHash", 1}}, Options: options.Index().SetUnique(true)},
			// Expired refresh tokens fail JWT validation anyway, so their records can go.
			{Keys: bson.D{{"expiresAt", 1}}, Options: options.Index().SetExpireAfterSeconds(0)},
		},
		"otp": {
			{Keys: bson.D{{"userEmail", 1}, {"operationType", 1}}},
		},
	}

	for collectionName, models := range indexes {
		collection := utils.GetDatabaseCollection(collectionName)
		if collection == nil {
			log.Println("Oops couldn't get the collection to create indexes::: ", collectionName)
			continue
		}
		ctx, cancel := utils.GetDatabaseContext()
		if _, err := collection.Indexes().CreateMany(ctx, models); err != nil {
			log.Println("Oops couldn't create indexes on "+collectionName+"::: ", err)
		}
		cancel()
	}
}
