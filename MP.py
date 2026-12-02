import tkinter as tk
from tkinter import ttk, filedialog, messagebox, scrolledtext
import hashlib
import os
import json
import datetime
import numpy as np
import pandas as pd
from pathlib import Path
import magic
import mimetypes
from PIL import Image, ImageTk
import exifread
import pickle
from sklearn.ensemble import RandomForestClassifier, GradientBoostingClassifier
from sklearn.model_selection import train_test_split, cross_val_score
from sklearn.preprocessing import StandardScaler, LabelEncoder
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score
import matplotlib.pyplot as plt
from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg
import seaborn as sns
import warnings
warnings.filterwarnings('ignore')

class AITamperingDetector:
    def __init__(self):
        self.database_file = "file_signatures_ai.json"
        self.model_file = "tampering_model.pkl"
        self.scaler_file = "feature_scaler.pkl"
        self.encoder_file = "label_encoder.pkl"
        self.training_data_file = "training_dataset.csv"
        self.load_resources()
        
    def load_resources(self):
        """Load all necessary resources"""
        # Load signatures database
        try:
            with open(self.database_file, 'r') as f:
                self.signatures = json.load(f)
        except:
            self.signatures = {}
        
        # Load or create ML model
        self.load_or_create_model()
        
        # Initialize training dataset
        self.training_data = self.load_training_data()
    
    def load_or_create_model(self):
        """Load existing model or create new one"""
        try:
            with open(self.model_file, 'rb') as f:
                self.model = pickle.load(f)
            with open(self.scaler_file, 'rb') as f:
                self.scaler = pickle.load(f)
            with open(self.encoder_file, 'rb') as f:
                self.encoder = pickle.load(f)
            self.model_trained = True
            print("✓ AI Model loaded successfully")
        except:
            self.model = GradientBoostingClassifier(n_estimators=100, random_state=42)
            self.scaler = StandardScaler()
            self.encoder = LabelEncoder()
            self.model_trained = False
            print("⚠ No trained model found. Please train the system.")
    
    def load_training_data(self):
        """Load or create training dataset"""
        if os.path.exists(self.training_data_file):
            return pd.read_csv(self.training_data_file)
        else:
            # Create empty DataFrame with proper columns
            columns = [
                'file_size', 'entropy', 'header_magic', 'footer_magic',
                'byte_distribution', 'metadata_changes', 'hash_variance',
                'modification_time_diff', 'file_type_consistency',
                'compression_ratio', 'is_tampered', 'tampering_type'
            ]
            return pd.DataFrame(columns=columns)
    
    def extract_advanced_features(self, filepath, original_hashes=None):
        """Extract advanced features for ML analysis"""
        features = {}
        
        try:
            with open(filepath, 'rb') as f:
                content = f.read()
            
            # Basic features
            features['file_size'] = len(content)
            features['entropy'] = self.calculate_entropy(content)
            
            # Header and footer analysis (first and last 100 bytes)
            features['header_magic'] = self.analyze_magic_bytes(content[:100])
            features['footer_magic'] = self.analyze_magic_bytes(content[-100:])
            
            # Byte distribution analysis
            features['byte_distribution'] = self.calculate_byte_distribution(content)
            
            # Metadata analysis
            metadata_features = self.extract_metadata_features(filepath)
            features.update(metadata_features)
            
            # Hash variance (if comparing with original)
            if original_hashes:
                current_hashes = self.calculate_multiple_hashes(content)
                features['hash_variance'] = self.calculate_hash_variance(
                    original_hashes, current_hashes
                )
            
            # Time analysis
            features['modification_time_diff'] = self.analyze_timestamps(filepath)
            
            # File type consistency
            features['file_type_consistency'] = self.check_file_type_consistency(filepath)
            
            # Compression analysis
            features['compression_ratio'] = self.analyze_compression(content)
            
        except Exception as e:
            print(f"Error extracting features: {e}")
        
        return features
    
    def calculate_entropy(self, data):
        """Calculate Shannon entropy of the file"""
        if not data:
            return 0
        
        byte_counts = np.zeros(256, dtype=np.int64)
        for byte in data:
            byte_counts[byte] += 1
        
        probabilities = byte_counts[byte_counts > 0] / len(data)
        return -np.sum(probabilities * np.log2(probabilities))
    
    def analyze_magic_bytes(self, data):
        """Analyze magic bytes pattern"""
        if len(data) < 2:
            return 0
        # Calculate variance in byte values
        return np.var(list(data))
    
    def calculate_byte_distribution(self, data):
        """Calculate byte distribution skewness"""
        if not data:
            return 0
        
        byte_counts = np.zeros(256)
        for byte in data:
            byte_counts[byte] += 1
        
        distribution = byte_counts / len(data)
        return np.std(distribution)  # Standard deviation of byte distribution
    
    def extract_metadata_features(self, filepath):
        """Extract metadata-based features"""
        features = {}
        
        try:
            file_type = self.detect_file_type(filepath)
            
            if 'image' in file_type:
                with Image.open(filepath) as img:
                    features['width'] = img.width
                    features['height'] = img.height
                    features['channels'] = len(img.getbands())
                    
                # EXIF analysis
                exif_changes = self.analyze_exif_inconsistencies(filepath)
                features['exif_inconsistencies'] = exif_changes
            
            # File system metadata
            stat_info = os.stat(filepath)
            features['metadata_changes'] = self.check_metadata_inconsistencies(stat_info)
            
        except:
            features['width'] = 0
            features['height'] = 0
            features['channels'] = 0
            features['exif_inconsistencies'] = 0
            features['metadata_changes'] = 0
        
        return features
    
    def analyze_exif_inconsistencies(self, filepath):
        """Check for EXIF metadata inconsistencies"""
        try:
            with open(filepath, 'rb') as f:
                tags = exifread.process_file(f)
            
            inconsistencies = 0
            
            # Check for suspicious EXIF patterns
            if tags:
                # Check if date/time makes sense
                date_tags = ['EXIF DateTimeOriginal', 'EXIF DateTimeDigitized', 
                            'Image DateTime']
                dates = []
                for tag in date_tags:
                    if tag in tags:
                        dates.append(str(tags[tag]))
                
                if dates:
                    # Check if dates are consistent
                    if len(set(dates)) > 1:
                        inconsistencies += 1
                
                # Check GPS data if present
                gps_tags = [tag for tag in tags if 'GPS' in tag]
                if len(gps_tags) % 2 != 0:  # GPS tags should come in pairs
                    inconsistencies += 1
            
            return inconsistencies
        except:
            return 0
    
    def check_metadata_inconsistencies(self, stat_info):
        """Check file system metadata for inconsistencies"""
        inconsistencies = 0
        
        # Check if modified time is before created time (impossible)
        if hasattr(stat_info, 'st_mtime') and hasattr(stat_info, 'st_ctime'):
            if stat_info.st_mtime < stat_info.st_ctime:
                inconsistencies += 1
        
        # Check if accessed time is before created time
        if hasattr(stat_info, 'st_atime') and hasattr(stat_info, 'st_ctime'):
            if stat_info.st_atime < stat_info.st_ctime:
                inconsistencies += 1
        
        return inconsistencies
    
    def calculate_multiple_hashes(self, content):
        """Calculate multiple hash types"""
        return {
            'md5': hashlib.md5(content).hexdigest(),
            'sha1': hashlib.sha1(content).hexdigest(),
            'sha256': hashlib.sha256(content).hexdigest(),
            'sha512': hashlib.sha512(content).hexdigest(),
            'blake2b': hashlib.blake2b(content).hexdigest()
        }
    
    def calculate_hash_variance(self, original_hashes, current_hashes):
        """Calculate variance between hash values"""
        if not original_hashes or not current_hashes:
            return 1.0
        
        matching = 0
        total = 0
        
        for hash_type in original_hashes:
            if hash_type in current_hashes:
                total += 1
                if original_hashes[hash_type] == current_hashes[hash_type]:
                    matching += 1
        
        return 1.0 - (matching / total) if total > 0 else 1.0
    
    def analyze_timestamps(self, filepath):
        """Analyze file timestamp inconsistencies"""
        try:
            stat_info = os.stat(filepath)
            
            current_time = datetime.datetime.now().timestamp()
            modified_time = stat_info.st_mtime
            created_time = stat_info.st_ctime
            
            # Calculate time differences
            time_since_modification = current_time - modified_time
            time_since_creation = current_time - created_time
            
            # If modified very recently but created long ago
            if time_since_modification < 3600 and time_since_creation > 86400:
                return 1.0
            
            return 0.0
        except:
            return 0.0
    
    def check_file_type_consistency(self, filepath):
        """Check if file extension matches actual content type"""
        try:
            # Get actual file type using magic
            mime = magic.Magic(mime=True)
            actual_type = mime.from_file(filepath)
            
            # Get extension
            extension = os.path.splitext(filepath)[1].lower()
            
            # Common type mappings
            type_mappings = {
                '.jpg': 'image/jpeg', '.jpeg': 'image/jpeg',
                '.png': 'image/png', '.gif': 'image/gif',
                '.pdf': 'application/pdf', '.txt': 'text/plain',
                '.docx': 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
                '.xlsx': 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet'
            }
            
            expected_type = type_mappings.get(extension, '')
            
            if expected_type and expected_type not in actual_type:
                return 0.0  # Inconsistent
            return 1.0  # Consistent
        except:
            return 0.5  # Unknown
    
    def analyze_compression(self, content):
        """Analyze compression patterns"""
        if len(content) < 100:
            return 1.0
        
        # Calculate basic compression ratio estimate
        unique_bytes = len(set(content))
        compression_ratio = unique_bytes / len(content) if len(content) > 0 else 1.0
        
        # Normalize to 0-1 range
        return min(1.0, compression_ratio)
    
    def detect_file_type(self, filepath):
        """Detect file type"""
        try:
            mime = magic.Magic(mime=True)
            return mime.from_file(filepath)
        except:
            return 'unknown'
    
    def train_model(self, training_files, labels, tampering_types):
        """Train the AI model"""
        try:
            # Extract features for all training files
            features_list = []
            for filepath, label, tamper_type in zip(training_files, labels, tampering_types):
                file_features = self.extract_advanced_features(filepath)
                file_features['is_tampered'] = label
                file_features['tampering_type'] = tamper_type
                features_list.append(file_features)
            
            # Convert to DataFrame
            df = pd.DataFrame(features_list)
            
            # Handle missing values
            df = df.fillna(0)
            
            # Prepare features and labels
            X = df.drop(['is_tampered', 'tampering_type'], axis=1, errors='ignore')
            y = df['is_tampered']
            
            # Encode labels if needed
            if y.dtype == 'object':
                y = self.encoder.fit_transform(y)
            
            # Scale features
            X_scaled = self.scaler.fit_transform(X)
            
            # Split data
            X_train, X_test, y_train, y_test = train_test_split(
                X_scaled, y, test_size=0.2, random_state=42
            )
            
            # Train model
            self.model.fit(X_train, y_train)
            
            # Evaluate model
            y_pred = self.model.predict(X_test)
            accuracy = accuracy_score(y_test, y_pred)
            precision = precision_score(y_test, y_pred, average='weighted', zero_division=0)
            recall = recall_score(y_test, y_pred, average='weighted', zero_division=0)
            f1 = f1_score(y_test, y_pred, average='weighted', zero_division=0)
            
            # Save model and scaler
            with open(self.model_file, 'wb') as f:
                pickle.dump(self.model, f)
            with open(self.scaler_file, 'wb') as f:
                pickle.dump(self.scaler, f)
            with open(self.encoder_file, 'wb') as f:
                pickle.dump(self.encoder, f)
            
            # Save training data
            df.to_csv(self.training_data_file, index=False)
            self.training_data = df
            
            self.model_trained = True
            
            return {
                'accuracy': accuracy * 100,
                'precision': precision * 100,
                'recall': recall * 100,
                'f1_score': f1 * 100,
                'samples_trained': len(X_train),
                'samples_test': len(X_test)
            }
            
        except Exception as e:
            print(f"Training error: {e}")
            return None
    
    def predict_tampering(self, filepath, original_hashes=None):
        """Predict tampering using AI model"""
        if not self.model_trained:
            return {
                'tampering_probability': 0.5,
                'confidence': 0.0,
                'message': 'Model not trained',
                'features_extracted': 0
            }
        
        try:
            # Extract features
            features = self.extract_advanced_features(filepath, original_hashes)
            
            # Prepare feature vector
            feature_df = pd.DataFrame([features])
            feature_df = feature_df.fillna(0)
            
            # Get all columns used during training
            if not self.training_data.empty:
                training_columns = self.training_data.drop(
                    ['is_tampered', 'tampering_type'], axis=1, errors='ignore'
                ).columns
                
                # Ensure feature_df has same columns
                for col in training_columns:
                    if col not in feature_df.columns:
                        feature_df[col] = 0
                
                # Reorder columns
                feature_df = feature_df[training_columns]
            
            # Scale features
            X_scaled = self.scaler.transform(feature_df)
            
            # Predict
            probability = self.model.predict_proba(X_scaled)[0]
            prediction = self.model.predict(X_scaled)[0]
            
            # Get confidence
            confidence = max(probability)
            
            # Map prediction back to label if encoder was used
            if hasattr(self.encoder, 'classes_'):
                prediction_label = self.encoder.inverse_transform([prediction])[0]
            else:
                prediction_label = 'Tampered' if prediction == 1 else 'Genuine'
            
            return {
                'tampering_probability': probability[1] if len(probability) > 1 else 0.5,
                'confidence': confidence * 100,
                'prediction': prediction_label,
                'features_extracted': len(features),
                'feature_importance': self.get_feature_importance() if hasattr(self.model, 'feature_importances_') else {}
            }
            
        except Exception as e:
            print(f"Prediction error: {e}")
            return {
                'tampering_probability': 0.5,
                'confidence': 0.0,
                'message': f'Prediction error: {str(e)}',
                'features_extracted': 0
            }
    
    def get_feature_importance(self):
        """Get feature importance from the model"""
        if hasattr(self.model, 'feature_importances_'):
            # Get feature names
            if not self.training_data.empty:
                feature_names = self.training_data.drop(
                    ['is_tampered', 'tampering_type'], axis=1, errors='ignore'
                ).columns
                
                importances = self.model.feature_importances_
                indices = np.argsort(importances)[::-1]
                
                importance_dict = {}
                for i in range(min(10, len(indices))):
                    importance_dict[feature_names[indices[i]]] = importances[indices[i]]
                
                return importance_dict
        return {}

class AdvancedFileTamperingGUI:
    def __init__(self, root):
        self.root = root
        self.root.title("AI-Powered File Tampering Detection System")
        self.root.geometry("1400x800")
        self.root.configure(bg='#2c3e50')
        
        # Initialize detector
        self.detector = AITamperingDetector()
        
        # Set style
        self.setup_styles()
        
        # Create GUI
        self.create_gui()
        
        # Initialize variables
        self.current_file = None
        self.training_mode = False
        self.training_files = []
        self.training_labels = []
        self.training_types = []
        
    def setup_styles(self):
        """Setup ttk styles"""
        style = ttk.Style()
        style.theme_use('clam')
        
        # Configure colors
        style.configure('Title.TLabel', 
                       background='#2c3e50', 
                       foreground='white',
                       font=('Arial', 24, 'bold'))
        
        style.configure('Heading.TLabel',
                       background='#34495e',
                       foreground='white',
                       font=('Arial', 12, 'bold'))
        
        style.configure('Result.TLabel',
                       background='#ecf0f1',
                       foreground='#2c3e50',
                       font=('Arial', 10))
        
        style.configure('Accurate.TLabel',
                       background='#27ae60',
                       foreground='white',
                       font=('Arial', 14, 'bold'))
        
        style.configure('Suspicious.TLabel',
                       background='#f39c12',
                       foreground='white',
                       font=('Arial', 14, 'bold'))
        
        style.configure('Tampered.TLabel',
                       background='#e74c3c',
                       foreground='white',
                       font=('Arial', 14, 'bold'))
        
        style.configure('Custom.TButton',
                       background='#3498db',
                       foreground='white',
                       font=('Arial', 10, 'bold'),
                       borderwidth=1)
        
        style.map('Custom.TButton',
                 background=[('active', '#2980b9')])
    
    def create_gui(self):
        """Create the main GUI interface"""
        # Main container
        main_container = ttk.Frame(self.root)
        main_container.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
        
        # Title
        title_frame = ttk.Frame(main_container)
        title_frame.pack(fill=tk.X, pady=(0, 20))
        
        ttk.Label(title_frame, 
                 text="🧠 AI-POWERED FILE TAMPERING DETECTOR",
                 style='Title.TLabel').pack()
        
        ttk.Label(title_frame,
                 text="Advanced Forgery Detection with Machine Learning",
                 style='Heading.TLabel').pack()
        
        # Main content area
        content_frame = ttk.Frame(main_container)
        content_frame.pack(fill=tk.BOTH, expand=True)
        
        # Left panel - File operations
        left_panel = ttk.Frame(content_frame, width=400)
        left_panel.pack(side=tk.LEFT, fill=tk.BOTH, padx=(0, 10))
        
        # Right panel - Results and visualization
        right_panel = ttk.Frame(content_frame)
        right_panel.pack(side=tk.RIGHT, fill=tk.BOTH, expand=True)
        
        # Create left panel widgets
        self.create_left_panel(left_panel)
        
        # Create right panel widgets
        self.create_right_panel(right_panel)
        
        # Status bar
        self.create_status_bar()
    
    def create_left_panel(self, parent):
        """Create left panel with file operations"""
        # File Selection Frame
        file_frame = ttk.LabelFrame(parent, text="📁 File Operations", padding=10)
        file_frame.pack(fill=tk.X, pady=(0, 10))
        
        ttk.Button(file_frame, 
                  text="Browse File", 
                  command=self.browse_file,
                  style='Custom.TButton').pack(fill=tk.X, pady=5)
        
        self.file_label = ttk.Label(file_frame, 
                                   text="No file selected",
                                   style='Result.TLabel')
        self.file_label.pack(fill=tk.X, pady=5)
        
        # Actions Frame
        action_frame = ttk.LabelFrame(parent, text="⚡ Actions", padding=10)
        action_frame.pack(fill=tk.X, pady=(0, 10))
        
        ttk.Button(action_frame,
                  text="Register File (Create Signature)",
                  command=self.register_file).pack(fill=tk.X, pady=2)
        
        ttk.Button(action_frame,
                  text="Verify File Integrity",
                  command=self.verify_file).pack(fill=tk.X, pady=2)
        
        ttk.Button(action_frame,
                  text="Deep Scan with AI",
                  command=self.deep_scan).pack(fill=tk.X, pady=2)
        
        ttk.Button(action_frame,
                  text="Batch Verify Folder",
                  command=self.batch_verify).pack(fill=tk.X, pady=2)
        
        # Training Frame
        training_frame = ttk.LabelFrame(parent, text="🤖 AI Training", padding=10)
        training_frame.pack(fill=tk.X, pady=(0, 10))
        
        ttk.Button(training_frame,
                  text="Enter Training Mode",
                  command=self.toggle_training_mode).pack(fill=tk.X, pady=2)
        
        ttk.Button(training_frame,
                  text="Train AI Model",
                  command=self.train_model).pack(fill=tk.X, pady=2)
        
        ttk.Button(training_frame,
                  text="View Model Performance",
                  command=self.show_model_performance).pack(fill=tk.X, pady=2)
        
        # Database Frame
        db_frame = ttk.LabelFrame(parent, text="🗄️ Database", padding=10)
        db_frame.pack(fill=tk.X)
        
        ttk.Button(db_frame,
                  text="View Registered Files",
                  command=self.view_registered_files).pack(fill=tk.X, pady=2)
        
        ttk.Button(db_frame,
                  text="Generate Report",
                  command=self.generate_report).pack(fill=tk.X, pady=2)
        
        ttk.Button(db_frame,
                  text="Clear Database",
                  command=self.clear_database).pack(fill=tk.X, pady=2)
        
        # System Info
        info_frame = ttk.LabelFrame(parent, text="ℹ️ System Information", padding=10)
        info_frame.pack(fill=tk.X, pady=(10, 0))
        
        self.model_status = ttk.Label(info_frame,
                                     text="AI Model: Not Trained",
                                     style='Result.TLabel')
        self.model_status.pack(fill=tk.X)
        
        self.db_status = ttk.Label(info_frame,
                                  text="Files Registered: 0",
                                  style='Result.TLabel')
        self.db_status.pack(fill=tk.X)
        
        self.update_status()
    
    def create_right_panel(self, parent):
        """Create right panel with results and visualization"""
        # Create notebook for tabs
        self.notebook = ttk.Notebook(parent)
        self.notebook.pack(fill=tk.BOTH, expand=True)
        
        # Results Tab
        results_tab = ttk.Frame(self.notebook)
        self.notebook.add(results_tab, text="📊 Results")
        
        self.create_results_tab(results_tab)
        
        # Visualization Tab
        viz_tab = ttk.Frame(self.notebook)
        self.notebook.add(viz_tab, text="📈 Visualization")
        
        self.create_visualization_tab(viz_tab)
        
        # Details Tab
        details_tab = ttk.Frame(self.notebook)
        self.notebook.add(details_tab, text="🔍 Detailed Analysis")
        
        self.create_details_tab(details_tab)
        
        # Training Tab
        training_tab = ttk.Frame(self.notebook)
        self.notebook.add(training_tab, text="🎓 AI Training")
        
        self.create_training_tab(training_tab)
    
    def create_results_tab(self, parent):
        """Create results display tab"""
        # Main result frame
        result_frame = ttk.Frame(parent)
        result_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
        
        # Accuracy Score
        accuracy_frame = ttk.LabelFrame(result_frame, text="🎯 Accuracy Score", padding=10)
        accuracy_frame.pack(fill=tk.X, pady=(0, 10))
        
        self.accuracy_label = ttk.Label(accuracy_frame,
                                       text="Not Calculated",
                                       style='Title.TLabel')
        self.accuracy_label.pack()
        
        # Confidence Level
        confidence_frame = ttk.LabelFrame(result_frame, text="📊 Confidence Level", padding=10)
        confidence_frame.pack(fill=tk.X, pady=(0, 10))
        
        self.confidence_progress = ttk.Progressbar(confidence_frame,
                                                  length=400,
                                                  mode='determinate')
        self.confidence_progress.pack(pady=5)
        
        self.confidence_label = ttk.Label(confidence_frame,
                                         text="Confidence: 0%",
                                         style='Result.TLabel')
        self.confidence_label.pack()
        
        # Detection Result
        detection_frame = ttk.LabelFrame(result_frame, text="🔍 Detection Result", padding=10)
        detection_frame.pack(fill=tk.X, pady=(0, 10))
        
        self.result_label = ttk.Label(detection_frame,
                                     text="No analysis performed",
                                     style='Result.TLabel')
        self.result_label.pack()
        
        # Tampering Indicators
        indicators_frame = ttk.LabelFrame(result_frame, text="⚠️ Tampering Indicators", padding=10)
        indicators_frame.pack(fill=tk.BOTH, expand=True)
        
        self.indicators_text = scrolledtext.ScrolledText(indicators_frame,
                                                        height=10,
                                                        wrap=tk.WORD)
        self.indicators_text.pack(fill=tk.BOTH, expand=True)
    
    def create_visualization_tab(self, parent):
        """Create visualization tab with charts"""
        viz_frame = ttk.Frame(parent)
        viz_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
        
        # Create matplotlib figure
        self.figure, ((ax1, ax2), (ax3, ax4)) = plt.subplots(2, 2, figsize=(10, 8))
        self.figure.patch.set_facecolor('#ecf0f1')
        
        self.canvas = FigureCanvasTkAgg(self.figure, viz_frame)
        self.canvas.get_tk_widget().pack(fill=tk.BOTH, expand=True)
        
        # Initialize empty charts
        self.update_visualizations()
    
    def create_details_tab(self, parent):
        """Create detailed analysis tab"""
        # Create text widget for detailed output
        self.details_text = scrolledtext.ScrolledText(parent,
                                                     wrap=tk.WORD,
                                                     font=('Courier', 10))
        self.details_text.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
    
    def create_training_tab(self, parent):
        """Create AI training tab"""
        training_frame = ttk.Frame(parent)
        training_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
        
        # Training Status
        status_frame = ttk.LabelFrame(training_frame, text="Training Status", padding=10)
        status_frame.pack(fill=tk.X, pady=(0, 10))
        
        self.training_status = ttk.Label(status_frame,
                                        text="Ready for training",
                                        style='Result.TLabel')
        self.training_status.pack()
        
        # Training Controls
        controls_frame = ttk.LabelFrame(training_frame, text="Training Controls", padding=10)
        controls_frame.pack(fill=tk.X, pady=(0, 10))
        
        ttk.Button(controls_frame,
                  text="Add Genuine File",
                  command=lambda: self.add_training_sample(0, "genuine")).pack(side=tk.LEFT, padx=5)
        
        ttk.Button(controls_frame,
                  text="Add Tampered File",
                  command=lambda: self.add_training_sample(1, "tampered")).pack(side=tk.LEFT, padx=5)
        
        ttk.Button(controls_frame,
                  text="Clear Training Samples",
                  command=self.clear_training_samples).pack(side=tk.LEFT, padx=5)
        
        # Training Samples
        samples_frame = ttk.LabelFrame(training_frame, text="Training Samples", padding=10)
        samples_frame.pack(fill=tk.BOTH, expand=True)
        
        # Create treeview for samples
        columns = ('File', 'Type', 'Status')
        self.training_tree = ttk.Treeview(samples_frame, columns=columns, show='headings')
        
        for col in columns:
            self.training_tree.heading(col, text=col)
            self.training_tree.column(col, width=100)
        
        scrollbar = ttk.Scrollbar(samples_frame, orient=tk.VERTICAL, command=self.training_tree.yview)
        self.training_tree.configure(yscrollcommand=scrollbar.set)
        
        self.training_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)
    
    def create_status_bar(self):
        """Create status bar at bottom"""
        self.status_bar = ttk.Label(self.root,
                                   text="Ready",
                                   relief=tk.SUNKEN,
                                   anchor=tk.W)
        self.status_bar.pack(side=tk.BOTTOM, fill=tk.X)
    
    def update_status(self):
        """Update system status"""
        files_count = len(self.detector.signatures)
        model_status = "Trained" if self.detector.model_trained else "Not Trained"
        
        self.db_status.config(text=f"Files Registered: {files_count}")
        self.model_status.config(text=f"AI Model: {model_status}")
    
    def browse_file(self):
        """Browse for a file"""
        filename = filedialog.askopenfilename(
            title="Select a file",
            filetypes=[
                ("All files", "*.*"),
                ("Images", "*.jpg *.jpeg *.png *.gif *.bmp"),
                ("Documents", "*.pdf *.doc *.docx *.txt"),
                ("Executables", "*.exe *.dll *.so")
            ]
        )
        
        if filename:
            self.current_file = filename
            self.file_label.config(text=f"Selected: {os.path.basename(filename)}")
            self.status_bar.config(text=f"File selected: {filename}")
    
    def register_file(self):
        """Register a new file"""
        if not self.current_file:
            messagebox.showwarning("No File", "Please select a file first!")
            return
        
        try:
            self.detector.register_file(self.current_file)
            messagebox.showinfo("Success", "File registered successfully!")
            self.update_status()
        except Exception as e:
            messagebox.showerror("Error", f"Failed to register file: {str(e)}")
    
    def verify_file(self):
        """Verify file integrity using traditional methods"""
        if not self.current_file:
            messagebox.showwarning("No File", "Please select a file first!")
            return
        
        try:
            # Get traditional verification
            result = self.detector.verify_file(self.current_file)
            
            # Update UI
            self.accuracy_label.config(text=f"{result['accuracy']}")
            self.result_label.config(text=f"{result['status']}: {result['message']}")
            
            # Update confidence
            confidence = float(result['accuracy'].strip('%'))
            self.confidence_progress['value'] = confidence
            self.confidence_label.config(text=f"Confidence: {result['accuracy']}")
            
            # Update indicators
            self.indicators_text.delete(1.0, tk.END)
            if result.get('tampering_indicators'):
                for indicator in result['tampering_indicators']:
                    self.indicators_text.insert(tk.END, f"⚠ {indicator}\n")
            else:
                self.indicators_text.insert(tk.END, "✅ No tampering indicators found\n")
            
            # Update details
            self.update_details(result)
            
            self.status_bar.config(text="Verification completed!")
            
        except Exception as e:
            messagebox.showerror("Error", f"Verification failed: {str(e)}")
    
    def deep_scan(self):
        """Perform deep scan using AI"""
        if not self.current_file:
            messagebox.showwarning("No File", "Please select a file first!")
            return
        
        if not self.detector.model_trained:
            messagebox.showwarning("Model Not Trained", 
                                 "AI model is not trained. Please train the model first or use traditional verification.")
            return
        
        try:
            # Get AI prediction
            filename = os.path.basename(self.current_file)
            original_hashes = None
            if filename in self.detector.signatures:
                original_hashes = self.detector.signatures[filename].get('hashes')
            
            prediction = self.detector.predict_tampering(self.current_file, original_hashes)
            
            # Calculate accuracy
            tampering_prob = prediction['tampering_probability']
            confidence = prediction['confidence']
            
            # Combined accuracy score
            if confidence > 70:
                accuracy = 100 - (tampering_prob * 100)
            else:
                accuracy = 50  # Default if low confidence
            
            # Update UI
            self.accuracy_label.config(text=f"{accuracy:.1f}%")
            self.confidence_progress['value'] = confidence
            self.confidence_label.config(text=f"Confidence: {confidence:.1f}%")
            
            # Determine result
            if tampering_prob < 0.3:
                result_text = "✅ GENUINE FILE"
                result_color = '#27ae60'
            elif tampering_prob < 0.7:
                result_text = "⚠ SUSPICIOUS FILE"
                result_color = '#f39c12'
            else:
                result_text = "❌ TAMPERED FILE"
                result_color = '#e74c3c'
            
            self.result_label.config(text=result_text)
            self.result_label.configure(background=result_color)
            
            # Update indicators
            self.indicators_text.delete(1.0, tk.END)
            self.indicators_text.insert(tk.END, f"AI Prediction: {prediction['prediction']}\n")
            self.indicators_text.insert(tk.END, f"Tampering Probability: {tampering_prob*100:.1f}%\n")
            self.indicators_text.insert(tk.END, f"Confidence Level: {confidence:.1f}%\n")
            self.indicators_text.insert(tk.END, f"Features Analyzed: {prediction['features_extracted']}\n")
            
            # Show feature importance
            if prediction.get('feature_importance'):
                self.indicators_text.insert(tk.END, "\nTop Features Considered:\n")
                for feature, importance in list(prediction['feature_importance'].items())[:5]:
                    self.indicators_text.insert(tk.END, f"  • {feature}: {importance:.3f}\n")
            
            # Update visualizations
            self.update_visualizations(tampering_prob, confidence, accuracy)
            
            # Update details
            self.details_text.delete(1.0, tk.END)
            self.details_text.insert(tk.END, "=== AI DEEP SCAN RESULTS ===\n\n")
            self.details_text.insert(tk.END, f"File: {os.path.basename(self.current_file)}\n")
            self.details_text.insert(tk.END, f"AI Prediction: {prediction['prediction']}\n")
            self.details_text.insert(tk.END, f"Accuracy Score: {accuracy:.1f}%\n")
            self.details_text.insert(tk.END, f"Confidence: {confidence:.1f}%\n")
            self.details_text.insert(tk.END, f"Tampering Probability: {tampering_prob*100:.1f}%\n")
            
            self.status_bar.config(text="Deep scan completed with AI!")
            
        except Exception as e:
            messagebox.showerror("Error", f"Deep scan failed: {str(e)}")
    
    def batch_verify(self):
        """Batch verify all files in a folder"""
        folder = filedialog.askdirectory(title="Select folder to verify")
        if not folder:
            return
        
        try:
            results = []
            files = [f for f in os.listdir(folder) if os.path.isfile(os.path.join(folder, f))]
            
            for i, filename in enumerate(files):
                filepath = os.path.join(folder, filename)
                
                # Update status
                self.status_bar.config(text=f"Processing {i+1}/{len(files)}: {filename}")
                self.root.update()
                
                # Verify file
                result = self.detector.verify_file(filepath)
                results.append((filename, result))
            
            # Show results
            result_text = "Batch Verification Results:\n\n"
            for filename, result in results:
                result_text += f"{filename}: {result['status']} ({result['accuracy']})\n"
            
            self.details_text.delete(1.0, tk.END)
            self.details_text.insert(tk.END, result_text)
            
            # Count statistics
            genuine = sum(1 for _, r in results if r['status'] == 'LEGITIMATE')
            tampered = len(results) - genuine
            
            messagebox.showinfo("Batch Complete", 
                              f"Processed {len(results)} files.\n"
                              f"Genuine: {genuine}\n"
                              f"Tampered/Suspicious: {tampered}")
            
            self.status_bar.config(text="Batch verification completed!")
            
        except Exception as e:
            messagebox.showerror("Error", f"Batch verification failed: {str(e)}")
    
    def toggle_training_mode(self):
        """Toggle training mode"""
        self.training_mode = not self.training_mode
        if self.training_mode:
            messagebox.showinfo("Training Mode", 
                              "Training mode activated!\n\n"
                              "1. Select files using 'Browse File'\n"
                              "2. Click 'Add Genuine File' for legitimate files\n"
                              "3. Click 'Add Tampered File' for modified files\n"
                              "4. Click 'Train AI Model' when you have enough samples")
            self.status_bar.config(text="Training mode: ON - Add training samples")
        else:
            self.status_bar.config(text="Training mode: OFF")
    
    def add_training_sample(self, label, label_type):
        """Add a file to training samples"""
        if not self.current_file:
            messagebox.showwarning("No File", "Please select a file first!")
            return
        
        if not self.training_mode:
            messagebox.showwarning("Training Mode Off", 
                                  "Please enable training mode first!")
            return
        
        self.training_files.append(self.current_file)
        self.training_labels.append(label)
        self.training_types.append(label_type)
        
        # Add to treeview
        self.training_tree.insert('', 'end', 
                                 values=(os.path.basename(self.current_file), 
                                        label_type.capitalize(),
                                        "Added"))
        
        messagebox.showinfo("Sample Added", 
                          f"File added as {label_type} sample.\n"
                          f"Total samples: {len(self.training_files)}")
    
    def clear_training_samples(self):
        """Clear all training samples"""
        self.training_files.clear()
        self.training_labels.clear()
        self.training_types.clear()
        
        # Clear treeview
        for item in self.training_tree.get_children():
            self.training_tree.delete(item)
        
        self.status_bar.config(text="Training samples cleared")
    
    def train_model(self):
        """Train the AI model with collected samples"""
        if len(self.training_files) < 10:
            messagebox.showwarning("Insufficient Data", 
                                  f"Need at least 10 samples for training.\n"
                                  f"Current: {len(self.training_files)} samples")
            return
        
        try:
            self.status_bar.config(text="Training AI model... Please wait.")
            self.root.update()
            
            # Train model
            metrics = self.detector.train_model(self.training_files, 
                                               self.training_labels,
                                               self.training_types)
            
            if metrics:
                # Show results
                result_text = (f"✅ Model Trained Successfully!\n\n"
                              f"Accuracy: {metrics['accuracy']:.2f}%\n"
                              f"Precision: {metrics['precision']:.2f}%\n"
                              f"Recall: {metrics['recall']:.2f}%\n"
                              f"F1-Score: {metrics['f1_score']:.2f}%\n"
                              f"Samples used: {metrics['samples_trained']}\n"
                              f"Test samples: {metrics['samples_test']}")
                
                messagebox.showinfo("Training Complete", result_text)
                
                # Update UI
                self.training_status.config(text=f"Model trained with {metrics['accuracy']:.1f}% accuracy")
                self.update_status()
                self.update_visualizations()
                
                self.status_bar.config(text="AI model trained successfully!")
            else:
                messagebox.showerror("Training Failed", "Model training failed!")
                
        except Exception as e:
            messagebox.showerror("Training Error", f"Failed to train model: {str(e)}")
            self.status_bar.config(text="Training failed!")
    
    def show_model_performance(self):
        """Show model performance metrics"""
        if not self.detector.model_trained:
            messagebox.showinfo("No Model", "AI model has not been trained yet!")
            return
        
        try:
            # Load training data
            if os.path.exists(self.detector.training_data_file):
                df = pd.read_csv(self.detector.training_data_file)
                
                # Calculate basic stats
                total_samples = len(df)
                genuine = len(df[df['is_tampered'] == 0])
                tampered = len(df[df['is_tampered'] == 1])
                
                # Show performance
                performance_text = (f"📊 MODEL PERFORMANCE REPORT\n\n"
                                  f"Total Training Samples: {total_samples}\n"
                                  f"Genuine Files: {genuine}\n"
                                  f"Tampered Files: {tampered}\n"
                                  f"Balance Ratio: {genuine/total_samples*100:.1f}% : {tampered/total_samples*100:.1f}%\n\n"
                                  f"Features Used: {len(df.columns) - 2}\n"
                                  f"Last Training: {datetime.datetime.fromtimestamp(os.path.getmtime(self.detector.model_file)).strftime('%Y-%m-%d %H:%M:%S')}")
                
                self.details_text.delete(1.0, tk.END)
                self.details_text.insert(tk.END, performance_text)
                
                # Switch to details tab
                self.notebook.select(3)  # Training tab
                
            else:
                messagebox.showinfo("No Data", "No training data found!")
                
        except Exception as e:
            messagebox.showerror("Error", f"Failed to show performance: {str(e)}")
    
    def view_registered_files(self):
        """View all registered files"""
        if not self.detector.signatures:
            messagebox.showinfo("Empty", "No files registered yet!")
            return
        
        files_text = "📋 REGISTERED FILES DATABASE\n\n"
        
        for filename, info in self.detector.signatures.items():
            files_text += f"File: {filename}\n"
            files_text += f"Type: {info.get('type', 'unknown')}\n"
            files_text += f"Registered: {info.get('timestamp', 'unknown')[:19]}\n"
            files_text += f"Size: {info.get('hashes', {}).get('file_size', 0)} bytes\n"
            files_text += "-" * 40 + "\n"
        
        self.details_text.delete(1.0, tk.END)
        self.details_text.insert(tk.END, files_text)
        
        # Switch to details tab
        self.notebook.select(2)
    
    def generate_report(self):
        """Generate comprehensive report"""
        try:
            report_data = {
                "report_generated": datetime.datetime.now().isoformat(),
                "system_info": {
                    "ai_model_trained": self.detector.model_trained,
                    "files_registered": len(self.detector.signatures),
                    "training_samples": len(self.detector.training_data) if not self.detector.training_data.empty else 0
                },
                "current_file": os.path.basename(self.current_file) if self.current_file else None,
                "registered_files": list(self.detector.signatures.keys()),
                "ai_model_metrics": self.get_model_metrics()
            }
            
            filename = f"forensic_report_{datetime.datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
            with open(filename, 'w') as f:
                json.dump(report_data, f, indent=4)
            
            messagebox.showinfo("Report Generated", 
                              f"Report saved as: {filename}\n"
                              f"Location: {os.path.abspath(filename)}")
            
            self.status_bar.config(text=f"Report generated: {filename}")
            
        except Exception as e:
            messagebox.showerror("Error", f"Failed to generate report: {str(e)}")
    
    def get_model_metrics(self):
        """Get model performance metrics"""
        if not self.detector.model_trained:
            return {"status": "Model not trained"}
        
        try:
            if not self.detector.training_data.empty:
                X = self.detector.training_data.drop(['is_tampered', 'tampering_type'], 
                                                   axis=1, errors='ignore')
                y = self.detector.training_data['is_tampered']
                
                X_scaled = self.detector.scaler.transform(X)
                y_pred = self.detector.model.predict(X_scaled)
                
                return {
                    "accuracy": accuracy_score(y, y_pred) * 100,
                    "precision": precision_score(y, y_pred, average='weighted', zero_division=0) * 100,
                    "recall": recall_score(y, y_pred, average='weighted', zero_division=0) * 100,
                    "f1_score": f1_score(y, y_pred, average='weighted', zero_division=0) * 100
                }
        except:
            pass
        
        return {"status": "Metrics calculation failed"}
    
    def clear_database(self):
        """Clear the file signatures database"""
        if messagebox.askyesno("Confirm", 
                              "Are you sure you want to clear the entire database?\n"
                              "This action cannot be undone!"):
            self.detector.signatures.clear()
            self.detector.save_signatures()
            self.update_status()
            messagebox.showinfo("Cleared", "Database cleared successfully!")
            self.status_bar.config(text="Database cleared")
    
    def update_details(self, result):
        """Update details tab with verification results"""
        self.details_text.delete(1.0, tk.END)
        
        details = "=== FILE VERIFICATION DETAILS ===\n\n"
        details += f"File: {result.get('file_name', 'N/A')}\n"
        details += f"Status: {result.get('status', 'N/A')}\n"
        details += f"Accuracy: {result.get('accuracy', 'N/A')}\n"
        details += f"Forgery Type: {result.get('forgery_type', 'N/A')}\n"
        details += f"Message: {result.get('message', 'N/A')}\n\n"
        
        details += "Hash Comparisons:\n"
        if 'comparisons' in result:
            for hash_type, status in result['comparisons'].items():
                details += f"  {hash_type.upper():10}: {status}\n"
        
        details += "\nTampering Indicators:\n"
        if result.get('tampering_indicators'):
            for indicator in result['tampering_indicators']:
                details += f"  ⚠ {indicator}\n"
        else:
            details += "  ✅ No indicators found\n"
        
        self.details_text.insert(tk.END, details)
        
        # Switch to details tab
        self.notebook.select(2)
    
    def update_visualizations(self, tampering_prob=None, confidence=None, accuracy=None):
        """Update visualization charts"""
        # Clear existing plots
        for ax in self.figure.get_axes():
            ax.clear()
        
        ax1, ax2, ax3, ax4 = self.figure.get_axes()
        
        if tampering_prob is not None and confidence is not None and accuracy is not None:
            # Chart 1: Accuracy Gauge
            self.create_gauge_chart(ax1, accuracy, "Accuracy Score")
            
            # Chart 2: Confidence vs Probability
            categories = ['Confidence', 'Tampering\nProbability']
            values = [confidence, tampering_prob * 100]
            colors = ['#3498db', '#e74c3c']
            ax2.bar(categories, values, color=colors)
            ax2.set_ylabel('Percentage (%)')
            ax2.set_title('Confidence vs Tampering Probability')
            ax2.set_ylim(0, 100)
            
            # Chart 3: Pie chart of prediction
            labels = ['Genuine', 'Suspicious', 'Tampered']
            sizes = [100 - tampering_prob * 100, 0, tampering_prob * 100]
            colors = ['#27ae60', '#f39c12', '#e74c3c']
            ax3.pie(sizes, labels=labels, colors=colors, autopct='%1.1f%%', startangle=90)
            ax3.set_title('File Authenticity Prediction')
            
            # Chart 4: Feature importance (if available)
            if hasattr(self.detector.model, 'feature_importances_'):
                try:
                    importances = self.detector.model.feature_importances_
                    indices = np.argsort(importances)[-10:]  # Top 10 features
                    
                    feature_names = []
                    if not self.detector.training_data.empty:
                        feature_names = self.detector.training_data.drop(
                            ['is_tampered', 'tampering_type'], axis=1, errors='ignore'
                        ).columns[indices]
                    else:
                        feature_names = [f'Feature {i}' for i in range(len(indices))]
                    
                    ax4.barh(range(len(indices)), importances[indices])
                    ax4.set_yticks(range(len(indices)))
                    ax4.set_yticklabels(feature_names, fontsize=8)
                    ax4.set_xlabel('Importance')
                    ax4.set_title('Top 10 Important Features')
                except:
                    ax4.text(0.5, 0.5, 'Feature importance\nnot available', 
                            ha='center', va='center')
            else:
                ax4.text(0.5, 0.5, 'Feature importance\nnot available', 
                        ha='center', va='center')
        else:
            # Default charts when no data
            for ax, title in zip([ax1, ax2, ax3, ax4], 
                                ['Accuracy Distribution', 'Model Confidence', 
                                 'File Types', 'Detection History']):
                ax.text(0.5, 0.5, f'{title}\n(No data available)', 
                       ha='center', va='center')
                ax.set_title(title)
        
        self.figure.tight_layout()
        self.canvas.draw()
    
    def create_gauge_chart(self, ax, value, title):
        """Create a gauge chart for accuracy"""
        # Create gauge background
        theta = np.linspace(0, np.pi, 100)
        r = np.ones_like(theta)
        
        # Plot gauge background
        ax.plot(theta, r, color='gray', linewidth=2)
        
        # Plot value indicator
        value_rad = (value / 100) * np.pi
        ax.plot([0, value_rad], [0, 1.1], color='#27ae60', linewidth=3)
        
        # Add value text
        ax.text(value_rad + 0.1, 1.1, f'{value:.1f}%', 
               fontsize=12, fontweight='bold')
        
        # Set gauge limits and labels
        ax.set_xlim(0, np.pi)
        ax.set_ylim(0, 1.2)
        ax.set_xticks([0, np.pi/4, np.pi/2, 3*np.pi/4, np.pi])
        ax.set_xticklabels(['0%', '25%', '50%', '75%', '100%'])
        ax.set_title(title)
        ax.grid(True, alpha=0.3)

def main():
    """Main function to run the application"""
    root = tk.Tk()
    
    # Set window icon (if available)
    try:
        root.iconbitmap('icon.ico')
    except:
        pass
    
    app = AdvancedFileTamperingGUI(root)
    
    # Center window
    root.update_idletasks()
    width = root.winfo_width()
    height = root.winfo_height()
    x = (root.winfo_screenwidth() // 2) - (width // 2)
    y = (root.winfo_screenheight() // 2) - (height // 2)
    root.geometry(f'{width}x{height}+{x}+{y}')
    
    root.mainloop()

if __name__ == "__main__":
    # Check and install required packages
    required_packages = [
        'Pillow',
        'python-magic',
        'exifread',
        'scikit-learn',
        'pandas',
        'numpy',
        'matplotlib',
        'seaborn'
    ]
    
    print("="*60)
    print("AI-POWERED FILE TAMPERING DETECTION SYSTEM")
    print("="*60)
    print("\nRequired packages:")
    for pkg in required_packages:
        print(f"  • {pkg}")
    
    print("\nTo install all packages, run:")
    print("pip install pillow python-magic exifread scikit-learn pandas numpy matplotlib seaborn")
    print("\nFor Windows users, also install:")
    print("pip install python-magic-bin")
    print("\nStarting GUI application...")
    print("="*60)
    
    main()