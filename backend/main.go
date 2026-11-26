package main

import (
	"context"
	"encoding/json"
	"log"

	"github.com/gofiber/fiber/v2"
	"github.com/gofiber/websocket/v2"
	"github.com/segmentio/kafka-go"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
)

type Payload struct {
	ID       uint   `gorm:"primaryKey"`
	Filename string `json:"filename"`
	Content  string `json:"content"` // Base64 encoded
	Status   string `json:"status"`
}

var db *gorm.DB
var kafkaWriter *kafka.Writer

func initDB() {
	dsn := "host=localhost user=postgres password=postgres dbname=analyzer port=5432 sslmode=disable"
	var err error
	db, err = gorm.Open(postgres.Open(dsn), &gorm.Config{})
	if err != nil {
		log.Println("Warning: Failed to connect to database. Is PostgreSQL running?", err)
	} else {
		err = db.AutoMigrate(&Payload{})
		if err != nil {
			log.Println("Warning: Failed to migrate database.", err)
		}
	}
}

func initKafka() {
	kafkaWriter = &kafka.Writer{
		Addr:     kafka.TCP("localhost:9092"),
		Topic:    "malware-ingest",
		Balancer: &kafka.LeastBytes{},
	}
}

func main() {
	initDB()
	initKafka()
	defer kafkaWriter.Close()

	app := fiber.New()

	// WebSocket upgrade middleware
	app.Use("/ws", func(c *fiber.Ctx) error {
		if websocket.IsWebSocketUpgrade(c) {
			c.Locals("allowed", true)
			return c.Next()
		}
		return fiber.ErrUpgradeRequired
	})

	app.Get("/ws", websocket.New(func(c *websocket.Conn) {
		var (
			mt  int
			msg []byte
			err error
		)
		for {
			if mt, msg, err = c.ReadMessage(); err != nil {
				log.Println("read:", err)
				break
			}
			
			var payload Payload
			if err := json.Unmarshal(msg, &payload); err != nil {
				log.Println("Invalid JSON received over WebSocket:", err)
				continue
			}

			// 1. Save to PostgreSQL
			payload.Status = "ingested"
			if db != nil {
				db.Create(&payload)
			}

			// 2. Push to Kafka
			err = kafkaWriter.WriteMessages(context.Background(),
				kafka.Message{
					Key:   []byte(payload.Filename),
					Value: msg,
				},
			)
			if err != nil {
				log.Println("Failed to write to kafka:", err)
			}

			log.Printf("Received and queued payload: %s", payload.Filename)

			// 3. Acknowledge Receipt via WebSocket
			response := map[string]string{"status": "queued", "filename": payload.Filename}
			respMsg, _ := json.Marshal(response)
			if err = c.WriteMessage(mt, respMsg); err != nil {
				log.Println("write:", err)
				break
			}
		}
	}))

	log.Println("Starting Fiber server on :3000")
	log.Fatal(app.Listen(":3000"))
}
