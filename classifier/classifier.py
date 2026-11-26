import torch
import torch.nn as nn
from pinecone import Pinecone, ServerlessSpec
import os

# ---------------------------------------------------------
# 1. Pinecone Vector Database Initialization
# ---------------------------------------------------------
PINECONE_API_KEY = os.environ.get("PINECONE_API_KEY", "YOUR_PINECONE_API_KEY")
INDEX_NAME = "malware-behavior-index"
EMBEDDING_DIM = 128 # Must match the output size of our neural network

print("[*] Initializing Pinecone connection...")
pc = Pinecone(api_key=PINECONE_API_KEY)

# Create index if it doesn't exist (mock configuration for AWS)
try:
    if INDEX_NAME not in pc.list_indexes().names():
        print(f"[*] Creating Pinecone index '{INDEX_NAME}'...")
        pc.create_index(
            name=INDEX_NAME,
            dimension=EMBEDDING_DIM,
            metric="cosine",
            spec=ServerlessSpec(
                cloud='aws', 
                region='us-east-1'
            ) 
        )
    index = pc.Index(INDEX_NAME)
    print("[*] Pinecone index ready.")
except Exception as e:
    print(f"[!] Pinecone initialization warning (Ensure API key is valid): {e}")
    index = None

# ---------------------------------------------------------
# 2. PyTorch Neural Network for AI Classification
# ---------------------------------------------------------
class BehaviorEmbeddingNet(nn.Module):
    """
    A simple Feed-Forward Neural Network to convert behavioral feature vectors 
    (e.g., frequencies of API calls, entropy levels) into dense embeddings.
    """
    def __init__(self, input_size, hidden_size, embedding_size):
        super(BehaviorEmbeddingNet, self).__init__()
        self.fc1 = nn.Linear(input_size, hidden_size)
        self.relu = nn.ReLU()
        self.fc2 = nn.Linear(hidden_size, embedding_size)

    def forward(self, x):
        out = self.fc1(x)
        out = self.relu(out)
        out = self.fc2(out) # Outputs the dense vector
        return out

# ---------------------------------------------------------
# 3. Main Workflow (with Caching)
# ---------------------------------------------------------
behavior_cache = {}

def process_behavior(behavior_string):
    """
    Simulates tokenizing a behavior string, passing it through the PyTorch model,
    and querying the vector DB for known malware family classifications.
    Uses a local dictionary cache to bypass processing on cache hits.
    """
    print(f"\n[*] Processing new behavior log: '{behavior_string}'")
    
    # Check local cache first
    behavior_hash = hash(behavior_string)
    if behavior_hash in behavior_cache:
        print("[*] ⚡ CACHE HIT! Bypassing PyTorch embedding and Pinecone lookup.")
        cached_result = behavior_cache[behavior_hash]
        print("\n--- Cached Classification Results ---")
        for match in cached_result:
            print(f"- Confidence: {match['score']:.4f} | Probable Family: {match['family']}")
        return
        
    print("[*] Cache miss. Starting ML pipeline...")
    
    # In a real system, you would tokenize 'behavior_string' (e.g., using Word2Vec or TF-IDF)
    # Here, we generate a dummy input tensor representing 256 behavioral features.
    input_features = 256
    dummy_input_tensor = torch.randn(1, input_features)
    
    # Initialize the PyTorch model
    model = BehaviorEmbeddingNet(input_size=input_features, hidden_size=256, embedding_size=EMBEDDING_DIM)
    model.eval() # Set to evaluation mode for inference
    
    # Generate the vector embedding
    with torch.no_grad():
        embedding_vector = model(dummy_input_tensor).numpy().tolist()[0]
        
    print(f"[*] Generated embedding vector of dimension {len(embedding_vector)}")
    
    # Query the Pinecone Vector Database
    if index is None:
        print("[!] Skipping Pinecone query due to initialization failure.")
        return

    try:
        print("[*] Querying Pinecone for similar behavior patterns...")
        query_response = index.query(
            vector=embedding_vector,
            top_k=3, # Retrieve top 3 closest matches
            include_metadata=True
        )
        
        print("\n--- Classification Results ---")
        if not query_response.get('matches'):
            print("No close matches found in the database. (Possible Zero-Day / Anomaly)")
            return
            
        results_to_cache = []
        for match in query_response.get('matches', []):
            family = match['metadata'].get('family', 'Unknown Family')
            risk_score = match['score']
            results_to_cache.append({'family': family, 'score': risk_score})
            print(f"- Confidence: {risk_score:.4f} | Probable Family: {family}")
            
        # Store in cache
        behavior_cache[behavior_hash] = results_to_cache
            
    except Exception as e:
        print(f"[!] Pinecone query failed: {e}")

if __name__ == "__main__":
    # Example usage based on extracted data from Task 3
    sample_extracted_behavior = "VirtualAlloc -> WriteProcessMemory -> CreateRemoteThread"
    process_behavior(sample_extracted_behavior)
