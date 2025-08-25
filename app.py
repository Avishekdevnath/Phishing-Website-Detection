import streamlit as st
import numpy as np
import pandas as pd
from simple_detector import simple_detect_phishing
import plotly.express as px

# Page configuration
st.set_page_config(
    page_title="🛑 Phishing Website Detection",
    page_icon="🛑",
    layout="wide",
    initial_sidebar_state="expanded"
)

# Custom CSS for better styling
st.markdown("""
<style>
    .main-header {
        font-size: 2.5rem;
        font-weight: bold;
        text-align: center;
        background: linear-gradient(90deg, #1f77b4, #ff6b6b);
        -webkit-background-clip: text;
        -webkit-text-fill-color: transparent;
        margin-bottom: 2rem;
        padding: 1rem;
    }
    .result-box {
        padding: 1.5rem;
        border-radius: 15px;
        margin: 1rem 0;
        text-align: center;
        font-size: 1.8rem;
        font-weight: bold;
        box-shadow: 0 4px 6px rgba(0, 0, 0, 0.1);
        transition: transform 0.2s;
    }
    .result-box:hover {
        transform: translateY(-2px);
    }
    .safe {
        background: linear-gradient(135deg, #d4edda, #c3e6cb);
        color: #155724;
        border: 3px solid #28a745;
    }
    .phishing {
        background: linear-gradient(135deg, #f8d7da, #f5c6cb);
        color: #721c24;
        border: 3px solid #dc3545;
    }
    .info-box {
        background: linear-gradient(135deg, #e7f3ff, #d1ecf1);
        padding: 1.5rem;
        border-radius: 15px;
        border-left: 5px solid #1f77b4;
        margin: 1rem 0;
        box-shadow: 0 2px 4px rgba(0, 0, 0, 0.1);
    }
    .metric-card {
        background: white;
        padding: 1rem;
        border-radius: 10px;
        box-shadow: 0 2px 4px rgba(0, 0, 0, 0.1);
        margin: 0.5rem 0;
    }
    .url-input {
        border-radius: 10px;
        border: 2px solid #e0e0e0;
        padding: 0.5rem;
    }
    .url-input:focus {
        border-color: #1f77b4;
        box-shadow: 0 0 0 0.2rem rgba(31, 119, 180, 0.25);
    }
    .stButton > button {
        border-radius: 10px;
        font-weight: bold;
        padding: 0.5rem 2rem;
        transition: all 0.3s;
    }
    .stButton > button:hover {
        transform: translateY(-2px);
        box-shadow: 0 4px 8px rgba(0, 0, 0, 0.2);
    }
    .confidence-meter {
        background: linear-gradient(90deg, #28a745, #ffc107, #dc3545);
        height: 20px;
        border-radius: 10px;
        margin: 1rem 0;
        position: relative;
    }
    .confidence-fill {
        height: 100%;
        border-radius: 10px;
        transition: width 0.5s;
    }
    .confidence-text {
        text-align: center;
        font-weight: bold;
        margin-top: 0.5rem;
    }
    .reason-item {
        background: white;
        padding: 0.5rem 1rem;
        margin: 0.25rem 0;
        border-radius: 8px;
        border-left: 4px solid #1f77b4;
        box-shadow: 0 1px 3px rgba(0, 0, 0, 0.1);
    }
</style>
""", unsafe_allow_html=True)

def display_confidence_meter(confidence):
    """Display a visual confidence meter"""
    if confidence > 80:
        color = "#dc3545"  # Red for high confidence phishing
    elif confidence > 60:
        color = "#ffc107"  # Yellow for medium confidence
    else:
        color = "#28a745"  # Green for low confidence
    
    st.markdown(f"""
    <div class="confidence-meter">
        <div class="confidence-fill" style="width: {confidence}%; background-color: {color};"></div>
    </div>
    <div class="confidence-text">Confidence: {confidence:.1f}%</div>
    """, unsafe_allow_html=True)

def display_reasons(reasons):
    """Display the reasons for the detection"""
    st.markdown("### 🔍 Detection Reasons")
    
    for reason in reasons:
        if reason.startswith("✅"):
            st.markdown(f"""
            <div class="reason-item" style="border-left-color: #28a745;">
                {reason}
            </div>
            """, unsafe_allow_html=True)
        elif reason.startswith("⚠️"):
            st.markdown(f"""
            <div class="reason-item" style="border-left-color: #ffc107;">
                {reason}
            </div>
            """, unsafe_allow_html=True)
        else:
            st.markdown(f"""
            <div class="reason-item">
                {reason}
            </div>
            """, unsafe_allow_html=True)

def main():
    """Main application"""
    # Header
    st.markdown('<h1 class="main-header">🛑 Phishing Website Detection</h1>', unsafe_allow_html=True)
    
    # Sidebar with improved styling
    with st.sidebar:
        st.markdown("""
        <div style="background: linear-gradient(135deg, #667eea 0%, #764ba2 100%); 
                    padding: 1rem; border-radius: 10px; color: white; margin-bottom: 1rem;">
            <h3 style="margin: 0; text-align: center;">📊 Detection System</h3>
        </div>
        """, unsafe_allow_html=True)
        
        st.markdown("""
        <div class="metric-card">
            <strong>Method:</strong> Rule-based Detection<br>
            <strong>Features:</strong> 10+ security indicators<br>
            <strong>Accuracy:</strong> High for real-world URLs<br>
            <strong>Speed:</strong> Instant analysis
        </div>
        """, unsafe_allow_html=True)
        
        st.markdown("""
        <div class="metric-card">
            <h4>🔍 Detection Rules</h4>
            • Legitimate domain check<br>
            • IP address detection<br>
            • Suspicious patterns<br>
            • URL shortening services<br>
            • HTTPS vs HTTP<br>
            • Domain structure analysis
        </div>
        """, unsafe_allow_html=True)
    
    # Main content
    col1, col2 = st.columns([2, 1])
    
    with col1:
        st.markdown("""
        <div style="background: white; padding: 2rem; border-radius: 15px; box-shadow: 0 4px 6px rgba(0, 0, 0, 0.1);">
            <h3 style="color: #1f77b4; margin-bottom: 1rem;">🔍 Check a URL</h3>
            <p style="color: #666; margin-bottom: 2rem;">Enter a URL to check if it's legitimate or a phishing attempt.</p>
        </div>
        """, unsafe_allow_html=True)
        
        # URL input with better styling
        url = st.text_input(
            "Enter URL:",
            placeholder="https://example.com",
            help="Enter the complete URL including http:// or https://",
            key="url_input"
        )
        
        # Prediction button
        if st.button("🔍 Analyze URL", type="primary", use_container_width=True):
            if url.strip() == "":
                st.warning("⚠️ Please enter a URL!")
            else:
                with st.spinner("🔍 Analyzing URL..."):
                    result = simple_detect_phishing(url)
                    
                    # Display result with improved styling
                    if result['result'] == "Phishing":
                        st.markdown(
                            f'<div class="result-box phishing">🚨 PHISHING DETECTED!</div>',
                            unsafe_allow_html=True
                        )
                        st.warning("⚠️ This URL appears to be a phishing attempt. Please be cautious!")
                    elif result['result'] == "Legitimate":
                        st.markdown(
                            f'<div class="result-box safe">✅ LEGITIMATE URL</div>',
                            unsafe_allow_html=True
                        )
                        st.success("✅ This URL appears to be legitimate.")
                    else:
                        st.markdown(
                            f'<div class="result-box" style="background: #f8f9fa; color: #6c757d; border: 3px solid #6c757d;">❓ UNKNOWN</div>',
                            unsafe_allow_html=True
                        )
                        st.info("❓ Unable to determine if this URL is safe or suspicious.")
                    
                    # Display confidence meter
                    st.markdown("### 📊 Confidence Level")
                    display_confidence_meter(result['confidence'])
                    
                    # Display reasons
                    display_reasons(result['reasons'])
                    
                    # Display domain info
                    st.markdown("### 🌐 Domain Information")
                    st.info(f"**Domain:** {result['domain']}")
                    st.info(f"**Detection Score:** {result['score']}")
    
    with col2:
        st.markdown("""
        <div style="background: white; padding: 1.5rem; border-radius: 15px; box-shadow: 0 4px 6px rgba(0, 0, 0, 0.1);">
            <h3 style="color: #1f77b4; margin-bottom: 1rem;">🎯 How it works</h3>
            <p style="color: #666; line-height: 1.6;">
            This system uses rule-based detection to identify phishing attempts:
            </p>
            <ul style="color: #666; line-height: 1.6;">
                <li><strong>Domain Analysis:</strong> Checks against known legitimate domains</li>
                <li><strong>Pattern Detection:</strong> Identifies suspicious URL patterns</li>
                <li><strong>Security Indicators:</strong> Analyzes HTTPS, IP addresses, etc.</li>
                <li><strong>Structure Analysis:</strong> Examines subdomains and URL length</li>
                <li><strong>Real-time Scoring:</strong> Provides confidence levels</li>
            </ul>
        </div>
        """, unsafe_allow_html=True)
        
        st.markdown("""
        <div style="background: #fff3cd; padding: 1.5rem; border-radius: 15px; border-left: 5px solid #ffc107; margin-top: 1rem;">
            <h4 style="color: #856404; margin-bottom: 1rem;">⚠️ Important Disclaimer</h4>
            <p style="color: #856404; line-height: 1.6;">
            This tool is for <strong>educational purposes only</strong>. 
            Always use multiple security measures and consult with security professionals for critical decisions.
            </p>
        </div>
        """, unsafe_allow_html=True)
    
    # Example URLs section with improved styling
    st.markdown("---")
    st.markdown("""
    <div style="background: white; padding: 2rem; border-radius: 15px; box-shadow: 0 4px 6px rgba(0, 0, 0, 0.1);">
        <h3 style="color: #1f77b4; margin-bottom: 1rem;">🧪 Try Example URLs</h3>
        <p style="color: #666; margin-bottom: 1.5rem;">Test the system with these example URLs:</p>
    </div>
    """, unsafe_allow_html=True)
    
    col1, col2, col3 = st.columns(3)
    
    with col1:
        if st.button("Test: Google", use_container_width=True):
            st.session_state.test_url = "https://www.google.com"
    
    with col2:
        if st.button("Test: GitHub", use_container_width=True):
            st.session_state.test_url = "https://github.com"
    
    with col3:
        if st.button("Test: Example Phishing", use_container_width=True):
            st.session_state.test_url = "http://paypal-secure-verify.com"
    
    # Auto-fill URL if test button was clicked
    if 'test_url' in st.session_state:
        st.text_input("Test URL:", value=st.session_state.test_url, key="test_input")
        if st.button("Analyze Test URL", key="test_analyze"):
            with st.spinner("🔍 Analyzing test URL..."):
                result = simple_detect_phishing(st.session_state.test_url)
                
                if result['result'] == "Phishing":
                    st.markdown(
                        f'<div class="result-box phishing">🚨 PHISHING DETECTED!</div>',
                        unsafe_allow_html=True
                    )
                elif result['result'] == "Legitimate":
                    st.markdown(
                        f'<div class="result-box safe">✅ LEGITIMATE URL</div>',
                        unsafe_allow_html=True
                    )
                else:
                    st.markdown(
                        f'<div class="result-box" style="background: #f8f9fa; color: #6c757d; border: 3px solid #6c757d;">❓ UNKNOWN</div>',
                        unsafe_allow_html=True
                    )
                
                display_confidence_meter(result['confidence'])
                display_reasons(result['reasons'])

if __name__ == "__main__":
    main()
