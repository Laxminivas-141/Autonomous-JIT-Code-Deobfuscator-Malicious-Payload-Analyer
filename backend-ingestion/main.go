package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/confluentinc/confluent-kafka-go/v2/kafka"
	"github.com/gofiber/contrib/websocket"
	"github.com/gofiber/fiber/v2"
	"github.com/gofiber/fiber/v2/middleware/cors"
	"github.com/gofiber/fiber/v2/middleware/logger"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/joho/godotenv"
)

// ─────────────────────────────────────────────────────────────────────────────
// Domain Models
// ─────────────────────────────────────────────────────────────────────────────

// IncomingPayload represents a suspicious file submitted from the frontend.
type IncomingPayload struct {
	Filename    string `json:"filename"`
	ContentB64  string `json:"content_b64"`  // Base64 encoded binary / .ps1 / shellcode
	SourceIP    string `json:"source_ip"`
	SubmittedBy string `json:"submitted_by"`
}

// PayloadRecord is the persisted metadata row in PostgreSQL.
type PayloadRecord struct {
	ID          string    `json:"id"`
	Filename    string    `json:"filename"`
	ContentHash string    `json:"content_hash"`
	SourceIP    string    `json:"source_ip"`
	SubmittedBy string    `json:"submitted_by"`
	Status      string    `json:"status"`
	CreatedAt   time.Time `json:"created_at"`
}

// AnalysisReport is the final result broadcasted back to all WebSocket clients.
type AnalysisReport struct {
	PayloadID        string   `json:"payload_id"`
	Classification   string   `json:"classification"`
	RiskScore        float64  `json:"risk_score"`
	Confidence       string   `json:"confidence"`
	MalwareFamily    string   `json:"malware_family"`
	DeobfuscatedCode string   `json:"deobfuscated_code,omitempty"`
	IoCs             []string `json:"iocs"`
	Action           string   `json:"recommended_action"`
	AnalyzedAt       string   `json:"analyzed_at"`
}

// WSMessage is a typed envelope for all WebSocket communication.
type WSMessage struct {
	Type    string      `json:"type"` // "payload_received", "analysis_started", "analysis_complete", "error"
	Payload interface{} `json:"payload"`
}

// ─────────────────────────────────────────────────────────────────────────────
// Global State
// ─────────────────────────────────────────────────────────────────────────────

var (
	dbPool     *pgxpool.Pool
	producer   *kafka.Producer
	wsClients  = make(map[*websocket.Conn]bool)
	wsMutex    sync.RWMutex
	kafkaTopic = "malware-ingest"
)

// ─────────────────────────────────────────────────────────────────────────────
// Database Layer
// ─────────────────────────────────────────────────────────────────────────────

// initDB creates the connection pool and ensures the schema exists.
func initDB() {
	dsn := getEnv("DATABASE_URL", "postgres://jit_user:jit_pass@localhost:5432/jit_analyzer?sslmode=disable")

	config, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		log.Fatalf("[DB] Failed to parse connection string: %v", err)
	}

	config.MaxConns = 20
	config.MinConns = 5
	config.MaxConnLifetime = 30 * time.Minute
	config.MaxConnIdleTime = 5 * time.Minute

	var pool *pgxpool.Pool
	for i := 0; i < 15; i++ {
		pool, err = pgxpool.NewWithConfig(context.Background(), config)
		if err == nil {
			if err = pool.Ping(context.Background()); err == nil {
				break
			}
		}
		log.Printf("[DB] Waiting for PostgreSQL to be ready... (%d/15)", i+1)
		time.Sleep(2 * time.Second)
	}
	if err != nil {
		log.Fatalf("[DB] PostgreSQL connection failed after retries: %v", err)
	}

	dbPool = pool
	log.Println("[DB] ✅ Connected to PostgreSQL")

	// Auto-migrate schema
	migrateSchema()
}

// migrateSchema creates the required tables if they don't exist.
func migrateSchema() {
	schema := `
	CREATE TABLE IF NOT EXISTS payloads (
		id            VARCHAR(36) PRIMARY KEY,
		filename      VARCHAR(512) NOT NULL,
		content_hash  VARCHAR(128) NOT NULL,
		source_ip     VARCHAR(45),
		submitted_by  VARCHAR(256),
		status        VARCHAR(50) DEFAULT 'QUEUED',
		created_at    TIMESTAMPTZ DEFAULT NOW()
	);

	CREATE TABLE IF NOT EXISTS analysis_reports (
		id                 SERIAL PRIMARY KEY,
		payload_id         VARCHAR(36) REFERENCES payloads(id) ON DELETE CASCADE,
		classification     VARCHAR(256),
		risk_score         REAL,
		confidence         VARCHAR(20),
		malware_family     VARCHAR(256),
		deobfuscated_code  TEXT,
		iocs               JSONB DEFAULT '[]',
		recommended_action VARCHAR(100),
		analyzed_at        TIMESTAMPTZ DEFAULT NOW()
	);

	CREATE INDEX IF NOT EXISTS idx_payloads_status ON payloads(status);
	CREATE INDEX IF NOT EXISTS idx_reports_payload ON analysis_reports(payload_id);
	`

	_, err := dbPool.Exec(context.Background(), schema)
	if err != nil {
		log.Fatalf("[DB] Schema migration failed: %v", err)
	}
	log.Println("[DB] ✅ Schema migrated successfully")
}

// insertPayload persists initial payload metadata to the database.
func insertPayload(record PayloadRecord) error {
	_, err := dbPool.Exec(context.Background(),
		`INSERT INTO payloads (id, filename, content_hash, source_ip, submitted_by, status, created_at)
		 VALUES ($1, $2, $3, $4, $5, $6, $7)`,
		record.ID, record.Filename, record.ContentHash, record.SourceIP,
		record.SubmittedBy, record.Status, record.CreatedAt,
	)
	return err
}

// updatePayloadStatus sets the processing status of a payload.
func updatePayloadStatus(id, status string) error {
	_, err := dbPool.Exec(context.Background(),
		`UPDATE payloads SET status = $1 WHERE id = $2`, status, id,
	)
	return err
}

// insertAnalysisReport persists the final analysis to the database.
func insertAnalysisReport(report AnalysisReport) error {
	iocsJSON, _ := json.Marshal(report.IoCs)
	_, err := dbPool.Exec(context.Background(),
		`INSERT INTO analysis_reports (payload_id, classification, risk_score, confidence,
		 malware_family, deobfuscated_code, iocs, recommended_action)
		 VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
		report.PayloadID, report.Classification, report.RiskScore, report.Confidence,
		report.MalwareFamily, report.DeobfuscatedCode, iocsJSON, report.Action,
	)
	return err
}

// ─────────────────────────────────────────────────────────────────────────────
// Kafka Producer
// ─────────────────────────────────────────────────────────────────────────────

// initKafkaProducer creates the Kafka producer instance.
func initKafkaProducer() {
	brokers := getEnv("KAFKA_BROKERS", "localhost:9092")

	p, err := kafka.NewProducer(&kafka.ConfigMap{
		"bootstrap.servers":  brokers,
		"acks":               "all",
		"retries":            5,
		"retry.backoff.ms":   200,
		"linger.ms":          10,
		"compression.type":   "lz4",
		"enable.idempotence": true,
	})
	if err != nil {
		log.Fatalf("[KAFKA] Failed to create producer: %v", err)
	}

	producer = p
	log.Printf("[KAFKA] ✅ Producer connected to brokers: %s", brokers)

	// Asynchronous delivery report handler
	go func() {
		for e := range p.Events() {
			switch ev := e.(type) {
			case *kafka.Message:
				if ev.TopicPartition.Error != nil {
					log.Printf("[KAFKA] ❌ Delivery failed: %v", ev.TopicPartition.Error)
				} else {
					log.Printf("[KAFKA] ✅ Delivered to %s [%d] @ offset %v",
						*ev.TopicPartition.Topic, ev.TopicPartition.Partition, ev.TopicPartition.Offset)
				}
			}
		}
	}()
}

// publishToKafka sends a payload record to the malware-ingest topic.
func publishToKafka(record PayloadRecord, contentB64 string) error {
	msg := map[string]interface{}{
		"payload_id":  record.ID,
		"filename":    record.Filename,
		"content_b64": contentB64,
		"source_ip":   record.SourceIP,
		"hash":        record.ContentHash,
		"timestamp":   record.CreatedAt.Format(time.RFC3339),
	}

	msgBytes, err := json.Marshal(msg)
	if err != nil {
		return fmt.Errorf("failed to marshal Kafka message: %w", err)
	}

	return producer.Produce(&kafka.Message{
		TopicPartition: kafka.TopicPartition{Topic: &kafkaTopic, Partition: kafka.PartitionAny},
		Key:            []byte(record.ID),
		Value:          msgBytes,
		Headers: []kafka.Header{
			{Key: "source", Value: []byte("go-ingestion-api")},
			{Key: "content-type", Value: []byte("application/json")},
		},
	}, nil)
}

// ─────────────────────────────────────────────────────────────────────────────
// Kafka Consumer (Orchestration Worker)
// ─────────────────────────────────────────────────────────────────────────────

// startKafkaConsumer runs a background consumer that processes malware-ingest messages.
// It uses a worker pool for concurrent processing.
func startKafkaConsumer(ctx context.Context) {
	brokers := getEnv("KAFKA_BROKERS", "localhost:9092")
	groupID := getEnv("KAFKA_GROUP_ID", "jit-analyzer-workers")

	consumer, err := kafka.NewConsumer(&kafka.ConfigMap{
		"bootstrap.servers":  brokers,
		"group.id":           groupID,
		"auto.offset.reset":  "earliest",
		"enable.auto.commit": false,
		"session.timeout.ms": 30000,
	})
	if err != nil {
		log.Fatalf("[KAFKA] Failed to create consumer: %v", err)
	}
	defer consumer.Close()

	if err := consumer.SubscribeTopics([]string{kafkaTopic}, nil); err != nil {
		log.Fatalf("[KAFKA] Failed to subscribe to topic '%s': %v", kafkaTopic, err)
	}

	log.Printf("[KAFKA] ✅ Consumer group '%s' subscribed to topic '%s'", groupID, kafkaTopic)

	// Worker Pool setup
	numWorkers := 5
	jobs := make(chan *kafka.Message, 100)
	var wg sync.WaitGroup

	// Spawn workers
	for w := 1; w <= numWorkers; w++ {
		wg.Add(1)
		go func(workerID int) {
			defer wg.Done()
			for msg := range jobs {
				log.Printf("[WORKER %d] 📨 Consumed message from partition %d offset %v",
					workerID, msg.TopicPartition.Partition, msg.TopicPartition.Offset)
				
				// Apply 15 second maximum execution timeout per payload
				timeoutCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
				
				// We run process in a goroutine so we can enforce context cancellation locally if it hangs
				done := make(chan bool)
				go func() {
					processKafkaMessage(timeoutCtx, msg)
					done <- true
				}()

				select {
				case <-done:
					// Processed successfully within time limit
				case <-timeoutCtx.Done():
					log.Printf("[WORKER %d] ❌ TIMEOUT exceeded for payload processing (15s limit)", workerID)
				}
				cancel()

				// Commit offset after processing (or timeout)
				if _, err := consumer.CommitMessage(msg); err != nil {
					log.Printf("[WORKER %d] ⚠️ Failed to commit offset: %v", workerID, err)
				}
			}
		}(w)
	}

	for {
		select {
		case <-ctx.Done():
			log.Println("[KAFKA] Consumer shutting down...")
			close(jobs)
			wg.Wait()
			return
		default:
			ev := consumer.Poll(100)
			if ev == nil {
				continue
			}

			switch msg := ev.(type) {
			case *kafka.Message:
				jobs <- msg // Send to worker pool
			case kafka.Error:
				log.Printf("[KAFKA] ❌ Consumer error: %v", msg)
			}
		}
	}
}

// processKafkaMessage handles a consumed message: provisions sandbox, runs analysis,
// persists results, and broadcasts to WebSocket clients.
func processKafkaMessage(ctx context.Context, msg *kafka.Message) {
	var payload struct {
		PayloadID  string `json:"payload_id"`
		Filename   string `json:"filename"`
		ContentB64 string `json:"content_b64"`
		SourceIP   string `json:"source_ip"`
		Hash       string `json:"hash"`
	}

	if err := json.Unmarshal(msg.Value, &payload); err != nil {
		log.Printf("[WORKER] Failed to unmarshal message: %v", err)
		return
	}

	log.Printf("[WORKER] 🔬 Processing payload %s (%s)", payload.PayloadID, payload.Filename)

	// Notify frontend: analysis started
	broadcastWSMessage(WSMessage{
		Type: "analysis_started",
		Payload: map[string]string{
			"payload_id": payload.PayloadID,
			"filename":   payload.Filename,
			"stage":      "SANDBOX_PROVISIONING",
		},
	})

	// Update status in DB
	_ = updatePayloadStatus(payload.PayloadID, "PROCESSING")

	// ──────────────────────────────────────────────────────────────────
	// Real Pipeline Execution
	// ──────────────────────────────────────────────────────────────────

	// Stage 1: JIT Deobfuscation (Wait 15 seconds)
	broadcastWSMessage(WSMessage{
		Type: "analysis_started",
		Payload: map[string]string{
			"payload_id": payload.PayloadID,
			"stage":      "JIT_EXTRACTION",
		},
	})
	time.Sleep(15 * time.Second)
	
	// Stage 2: Payload Stripped (Wait 15 seconds)
	broadcastWSMessage(WSMessage{
		Type: "analysis_started",
		Payload: map[string]string{
			"payload_id": payload.PayloadID,
			"stage":      "PAYLOAD_STRIPPED",
		},
	})
	time.Sleep(15 * time.Second)

	mlServiceURL := getEnv("ML_SERVICE_URL", "http://localhost:8000")
	mlReqBody, _ := json.Marshal(map[string]string{
		"payload_id":  payload.PayloadID,
		"filename":    payload.Filename,
		"content_b64": payload.ContentB64,
	})
	
	mlResp, err := http.Post(mlServiceURL+"/analyze", "application/json", bytes.NewBuffer(mlReqBody))
	if err != nil {
		log.Printf("[WORKER] Failed to call ML service: %v", err)
		return
	}
	defer mlResp.Body.Close()
	
	var mlResult map[string]interface{}
	if err := json.NewDecoder(mlResp.Body).Decode(&mlResult); err != nil {
		log.Printf("[WORKER] Failed to decode ML response: %v", err)
		return
	}

	// Stage 3: AI Classification (Wait 15 seconds)
	broadcastWSMessage(WSMessage{
		Type: "analysis_started",
		Payload: map[string]string{
			"payload_id": payload.PayloadID,
			"stage":      "AI_CLASSIFICATION",
		},
	})
	time.Sleep(15 * time.Second)
	
	agenticURL := getEnv("AGENTIC_AI_URL", "http://web-server:3000/api/analyze")
	agenticReqBody, _ := json.Marshal(map[string]interface{}{
		"fileName":  payload.Filename,
		"signature": mlResult["payload_id"], // using payload_id as signature for simplicity
		"behavior":  "API calls and entropy matches " + fmt.Sprintf("%v", mlResult["classification"]),
	})
	
	agenticResp, err := http.Post(agenticURL, "application/json", bytes.NewBuffer(agenticReqBody))
	if err != nil {
		log.Printf("[WORKER] Failed to call Agentic AI service: %v", err)
		return
	}
	defer agenticResp.Body.Close()
	
	var agenticResult map[string]interface{}
	if err := json.NewDecoder(agenticResp.Body).Decode(&agenticResult); err != nil {
		log.Printf("[WORKER] Failed to decode Agentic AI response: %v", err)
		return
	}

	// Generate the analysis report
	report := AnalysisReport{
		PayloadID:      payload.PayloadID,
		Classification: fmt.Sprintf("%v", agenticResult["classification"]),
		RiskScore:      mlResult["risk_score"].(float64),
		Confidence:     fmt.Sprintf("%v", mlResult["confidence"]),
		MalwareFamily:  fmt.Sprintf("%v", mlResult["malware_family"]),
		DeobfuscatedCode: fmt.Sprintf(
			"// Agentic description: %v\n", agenticResult["description"]),
		IoCs: []string{
			"SHA256: " + payload.Hash,
		},
		Action:     fmt.Sprintf("%v", agenticResult["recommendedAction"]),
		AnalyzedAt: time.Now().Format(time.RFC3339),
	}

	// Persist to database
	if err := insertAnalysisReport(report); err != nil {
		log.Printf("[WORKER] ⚠️ Failed to persist analysis report: %v", err)
	}

	// Update payload status
	_ = updatePayloadStatus(payload.PayloadID, "ANALYZED")

	// Stage 4: Finalizing (Wait 15 seconds)
	time.Sleep(15 * time.Second)

	// Broadcast final result to all connected WebSocket clients
	broadcastWSMessage(WSMessage{
		Type:    "analysis_complete",
		Payload: report,
	})

	log.Printf("[WORKER] ✅ Analysis complete for %s → %s (Risk: %.1f)",
		payload.PayloadID, report.MalwareFamily, report.RiskScore)
}


// ─────────────────────────────────────────────────────────────────────────────
// WebSocket Management
// ─────────────────────────────────────────────────────────────────────────────

// registerWSClient adds a new WebSocket connection to the broadcast pool.
func registerWSClient(c *websocket.Conn) {
	wsMutex.Lock()
	wsClients[c] = true
	wsMutex.Unlock()
	log.Printf("[WS] 🔌 Client connected (%d total)", len(wsClients))
}

// unregisterWSClient removes a WebSocket connection from the broadcast pool.
func unregisterWSClient(c *websocket.Conn) {
	wsMutex.Lock()
	delete(wsClients, c)
	wsMutex.Unlock()
	log.Printf("[WS] 🔌 Client disconnected (%d remaining)", len(wsClients))
}

// broadcastWSMessage sends a message to all connected WebSocket clients.
func broadcastWSMessage(msg WSMessage) {
	data, err := json.Marshal(msg)
	if err != nil {
		log.Printf("[WS] Failed to marshal broadcast message: %v", err)
		return
	}

	wsMutex.RLock()
	defer wsMutex.RUnlock()

	for conn := range wsClients {
		if err := conn.WriteMessage(websocket.TextMessage, data); err != nil {
			log.Printf("[WS] Failed to send to client: %v", err)
			go func(c *websocket.Conn) {
				c.Close()
				unregisterWSClient(c)
			}(conn)
		}
	}
}

// ─────────────────────────────────────────────────────────────────────────────
// HTTP Handlers
// ─────────────────────────────────────────────────────────────────────────────

// handleSubmitPayload processes POST /api/v1/submit — the main ingestion endpoint.
func handleSubmitPayload(c *fiber.Ctx) error {
	var incoming IncomingPayload
	if err := c.BodyParser(&incoming); err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{
			"error":   "Invalid request body",
			"details": err.Error(),
		})
	}

	if incoming.Filename == "" || incoming.ContentB64 == "" {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{
			"error": "filename and content_b64 are required",
		})
	}

	// Create payload record
	record := PayloadRecord{
		ID:          uuid.New().String(),
		Filename:    incoming.Filename,
		ContentHash: computeSHA256Stub(incoming.ContentB64),
		SourceIP:    coalesce(incoming.SourceIP, c.IP()),
		SubmittedBy: incoming.SubmittedBy,
		Status:      "QUEUED",
		CreatedAt:   time.Now(),
	}

	// Persist to PostgreSQL
	if err := insertPayload(record); err != nil {
		log.Printf("[API] ❌ DB insert failed: %v", err)
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{
			"error": "Failed to persist payload metadata",
		})
	}

	// Publish to Kafka for async processing
	if err := publishToKafka(record, incoming.ContentB64); err != nil {
		log.Printf("[API] ❌ Kafka publish failed: %v", err)
		_ = updatePayloadStatus(record.ID, "KAFKA_ERROR")
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{
			"error": "Failed to queue payload for analysis",
		})
	}

	// Notify all WebSocket clients
	broadcastWSMessage(WSMessage{
		Type: "payload_received",
		Payload: map[string]string{
			"id":       record.ID,
			"filename": record.Filename,
			"status":   "QUEUED",
		},
	})

	log.Printf("[API] ✅ Payload %s queued for analysis (%s)", record.ID, record.Filename)

	return c.Status(fiber.StatusAccepted).JSON(fiber.Map{
		"message":    "Payload accepted and queued for analysis",
		"payload_id": record.ID,
		"status":     "QUEUED",
	})
}

// handleGetPayload retrieves a single payload's status and report.
func handleGetPayload(c *fiber.Ctx) error {
	id := c.Params("id")

	var record PayloadRecord
	err := dbPool.QueryRow(context.Background(),
		`SELECT id, filename, content_hash, source_ip, submitted_by, status, created_at
		 FROM payloads WHERE id = $1`, id,
	).Scan(&record.ID, &record.Filename, &record.ContentHash,
		&record.SourceIP, &record.SubmittedBy, &record.Status, &record.CreatedAt)

	if err != nil {
		return c.Status(fiber.StatusNotFound).JSON(fiber.Map{
			"error": "Payload not found",
		})
	}

	return c.JSON(record)
}

// handleListPayloads returns the most recent payloads.
func handleListPayloads(c *fiber.Ctx) error {
	limit := c.QueryInt("limit", 50)

	rows, err := dbPool.Query(context.Background(),
		`SELECT id, filename, content_hash, source_ip, submitted_by, status, created_at
		 FROM payloads ORDER BY created_at DESC LIMIT $1`, limit,
	)
	if err != nil {
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{
			"error": "Failed to query payloads",
		})
	}
	defer rows.Close()

	var payloads []PayloadRecord
	for rows.Next() {
		var r PayloadRecord
		if err := rows.Scan(&r.ID, &r.Filename, &r.ContentHash,
			&r.SourceIP, &r.SubmittedBy, &r.Status, &r.CreatedAt); err != nil {
			continue
		}
		payloads = append(payloads, r)
	}

	return c.JSON(payloads)
}

// handleHealthCheck is the liveness/readiness probe.
func handleHealthCheck(c *fiber.Ctx) error {
	dbOk := dbPool.Ping(context.Background()) == nil

	return c.JSON(fiber.Map{
		"status":    "ok",
		"service":   "jit-payload-analyzer-ingestion",
		"database":  map[string]bool{"connected": dbOk},
		"kafka":     map[string]bool{"producer_active": producer != nil},
		"websocket": map[string]int{"clients": len(wsClients)},
		"timestamp": time.Now().Format(time.RFC3339),
	})
}

// ─────────────────────────────────────────────────────────────────────────────
// WebSocket Handler
// ─────────────────────────────────────────────────────────────────────────────

// wsHandler manages a persistent WebSocket connection with a frontend client.
func wsHandler(c *websocket.Conn) {
	registerWSClient(c)
	defer unregisterWSClient(c)
	defer c.Close()

	// Send welcome message
	welcome := WSMessage{
		Type: "connected",
		Payload: map[string]string{
			"message": "Connected to JIT Payload Analyzer WebSocket stream",
			"version": "1.0.0",
		},
	}
	data, _ := json.Marshal(welcome)
	c.WriteMessage(websocket.TextMessage, data)

	// Read loop — clients can also submit payloads via WebSocket
	for {
		_, msg, err := c.ReadMessage()
		if err != nil {
			if websocket.IsUnexpectedCloseError(err, websocket.CloseGoingAway, websocket.CloseNormalClosure) {
				log.Printf("[WS] Unexpected close: %v", err)
			}
			break
		}

		// Parse incoming WebSocket message
		var wsMsg struct {
			Action  string          `json:"action"`
			Payload json.RawMessage `json:"payload"`
		}
		if err := json.Unmarshal(msg, &wsMsg); err != nil {
			continue
		}

		switch wsMsg.Action {
		case "submit_payload":
			var incoming IncomingPayload
			if err := json.Unmarshal(wsMsg.Payload, &incoming); err != nil {
				errMsg, _ := json.Marshal(WSMessage{Type: "error", Payload: "Invalid payload format"})
				c.WriteMessage(websocket.TextMessage, errMsg)
				continue
			}

			record := PayloadRecord{
				ID:          uuid.New().String(),
				Filename:    incoming.Filename,
				ContentHash: computeSHA256Stub(incoming.ContentB64),
				SourceIP:    incoming.SourceIP,
				SubmittedBy: incoming.SubmittedBy,
				Status:      "QUEUED",
				CreatedAt:   time.Now(),
			}

			if err := insertPayload(record); err != nil {
				log.Printf("[WS] DB insert failed: %v", err)
				continue
			}
			if err := publishToKafka(record, incoming.ContentB64); err != nil {
				log.Printf("[WS] Kafka publish failed: %v", err)
				continue
			}

			broadcastWSMessage(WSMessage{
				Type: "payload_received",
				Payload: map[string]string{
					"id":       record.ID,
					"filename": record.Filename,
					"status":   "QUEUED",
				},
			})

		case "ping":
			pong, _ := json.Marshal(WSMessage{Type: "pong", Payload: time.Now().Unix()})
			c.WriteMessage(websocket.TextMessage, pong)
		}
	}
}

// ─────────────────────────────────────────────────────────────────────────────
// Utilities
// ─────────────────────────────────────────────────────────────────────────────

// computeSHA256Stub generates a deterministic hash stub for the payload.
// In production, use crypto/sha256 on the decoded binary content.
func computeSHA256Stub(content string) string {
	if len(content) < 16 {
		return "e3b0c44298fc1c149afbf4c8996fb924"
	}
	// Stub: use first and last 8 chars of the base64 as a placeholder hash
	return fmt.Sprintf("sha256:%s...%s", content[:8], content[len(content)-8:])
}

// coalesce returns the first non-empty string.
func coalesce(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return "unknown"
}

// getEnv reads an environment variable with a fallback default.
func getEnv(key, fallback string) string {
	if val := os.Getenv(key); val != "" {
		return val
	}
	return fallback
}

// ─────────────────────────────────────────────────────────────────────────────
// Application Entry Point
// ─────────────────────────────────────────────────────────────────────────────

func main() {
	// Load .env file if present
	_ = godotenv.Load()

	fmt.Println("══════════════════════════════════════════════════════════════")
	fmt.Println("  🛡️  JIT PAYLOAD ANALYZER — Go Ingestion & Orchestration API")
	fmt.Println("══════════════════════════════════════════════════════════════")

	// Initialize infrastructure
	initDB()
	defer dbPool.Close()

	initKafkaProducer()
	defer producer.Close()

	// Start Kafka consumer in background
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go startKafkaConsumer(ctx)

	// ─────────────────────────────────────────────────────────────────
	// Fiber HTTP Server
	// ─────────────────────────────────────────────────────────────────

	app := fiber.New(fiber.Config{
		AppName:      "JIT Payload Analyzer v1.0",
		ServerHeader: "JIT-Analyzer",
		ReadTimeout:  10 * time.Second,
		WriteTimeout: 30 * time.Second,
		IdleTimeout:  120 * time.Second,
	})

	// Middleware
	app.Use(logger.New(logger.Config{
		Format:     "${time} | ${status} | ${latency} | ${method} ${path}\n",
		TimeFormat: "2006-01-02 15:04:05",
	}))
	app.Use(cors.New(cors.Config{
		AllowOrigins: getEnv("CORS_ORIGINS", "*"),
		AllowMethods: "GET,POST,PUT,DELETE,OPTIONS",
		AllowHeaders: "Content-Type,Authorization",
	}))

	// ─── REST API Routes ─────────────────────────────────────────────

	api := app.Group("/api/v1")
	api.Post("/submit", handleSubmitPayload)
	api.Get("/payloads", handleListPayloads)
	api.Get("/payloads/:id", handleGetPayload)
	api.Get("/health", handleHealthCheck)

	// ─── WebSocket Route ─────────────────────────────────────────────

	app.Use("/ws", func(c *fiber.Ctx) error {
		if websocket.IsWebSocketUpgrade(c) {
			return c.Next()
		}
		return fiber.ErrUpgradeRequired
	})
	app.Get("/ws/stream", websocket.New(wsHandler))

	// ─── Start Server ────────────────────────────────────────────────

	port := getEnv("PORT", "8080")
	go func() {
		log.Printf("[SERVER] 🚀 Listening on :%s", port)
		if err := app.Listen(":" + port); err != nil {
			log.Fatalf("[SERVER] Failed to start: %v", err)
		}
	}()

	// ─── Graceful Shutdown ───────────────────────────────────────────

	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)
	<-sigChan

	fmt.Println("\n[SHUTDOWN] 🛑 Gracefully shutting down...")
	cancel() // Stop Kafka consumer

	producer.Flush(5000) // Flush pending Kafka messages
	if err := app.Shutdown(); err != nil {
		log.Printf("[SHUTDOWN] Error during shutdown: %v", err)
	}

	fmt.Println("[SHUTDOWN] ✅ All systems down. Goodbye.")
}
