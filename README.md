# Ai-Based_Image_Tampering_Detector

  Historically, identifying digital forgeries required manual forensic analysis or access to the original, unedited source file. As manipulation tools become more sophisticated, there is a modern necessity for automated, proactive security measures. This project addresses the need for a high-speed, AI-driven forensic tool that can detect localized manipulations—such as splices, erasures, or "Photoshopping"—within a single digital file. By utilizing Convolutional Neural Networks (CNNs) via TensorFlow/Keras, the system identifies microscopic inconsistencies in pixel patterns and compression levels that are invisible to the human eye. This provides a framework for verifying digital integrity in journalism, legal evidence, and social media.

  Key Features:
1. Single-Image Forensic Classification:
Classifies standalone images (.jpg, .jpeg, .png) as Original Image or Tampered Image without requiring an original unedited reference file or external metadata signatures.
Built around a binary classification setup (> 0.5 decision threshold) trained on authentic (CASIA2/Au) and tampered (CASIA2/Tp) samples.

2. Custom CNN Architecture for Spatial & Local Pattern Learning:
Uses a Convolutional Neural Network built with TensorFlow/Keras (Conv2D layers with 3x3 kernels and ReLU activation, MaxPooling2D downsampling, Flatten, a 64-unit Dense hidden layer, and a sigmoid output neuron) compiled with adam and binary_crossentropy.
Designed to capture spatial pixel patterns and local inconsistencies rather than treating pixels as independent tabular features.

3. Confidence Score Display for Ambiguity Awareness:
Computes a percentage confidence score from the model's sigmoid probability (score * 100 for tampered predictions and (1 - score) * 100 for original predictions) rather than showing only a plain text verdict.
Helps highlight borderline cases—such as lower-confidence predictions around ~60% versus higher-confidence verdicts—where manual review or threshold caution is warranted.

4. Clear Scope & Extension Path:
Separates the working prototype from planned enhancements such as Error Level Analysis (ELA) preprocessing, tamper localization, and broader robustness testing.

5.Dual Execution Modes: CLI Tester & Desktop GUI
Command-Line Interface (test_model.py): Loads tampering_model.keras, prompts for an image path, runs preprocessing and inference, and prints the predicted class directly to the terminal.
Desktop GUI (gui_detector.py): Built with tkinter and Pillow (500x650 window) featuring a file picker dialog, color-coded verdict labels (red for tampered, green for original), and confidence readout.

Tech Stack:
1. Language: Python 3.9+
2. ML & Math: TensorFlow / Keras, NumPy
3. Image & UI: Pillow (PIL), Tkinter
4. Dataset: CASIA2 (CASIA2/Au and CASIA2/Tp)
5. Planned Extensions: Error Level Analysis (ELA) preprocessing, Streamlit UI, OpenCV

