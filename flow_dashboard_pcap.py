import streamlit as st
import pandas as pd
import plotly.express as px
import joblib
import numpy as np


model = joblib.load('flow_model.pkl')
label_map = {0: 'Normal', 1: 'Anomaly'}

st.set_page_config(page_title="Flow Dashboard", layout="centered")
st.title(" AI-Powered Network Flow Dashboard")


try:
    df = pd.read_csv('flow_features.csv')
    columns = ['flow_duration', 'total_packets', 'total_bytes', 'avg_packet_size']


    X = df[columns]

  
    predictions = model.predict(X)

 
    if len(model.classes_) == 2:
        probabilities = model.predict_proba(X)
        confidence_scores = [round(prob[pred], 2) for prob, pred in zip(probabilities, predictions)]
    else:
        confidence_scores = ['N/A'] * len(predictions)


    df['Prediction'] = [label_map[p] for p in predictions]
    df['Confidence'] = confidence_scores

    df.to_csv('instagram_flow_predictions.csv', index=False)


    st.subheader(" Flow Predictions")
    st.dataframe(df)

    st.subheader("📊 Prediction Summary")
    pie_data = df['Prediction'].value_counts().reset_index()
    pie_data.columns = ['Prediction', 'Count']

    fig = px.pie(pie_data, values='Count', names='Prediction',
                 title='Flow Classification: Normal vs Anomaly',
                 color_discrete_map={'Normal': 'green', 'Anomaly': 'red'})

    st.plotly_chart(fig)

    st.success("✅ Dashboard and CSV report generated successfully!")

except FileNotFoundError:
    st.error("flow_features.csv not found. Please run the feature extraction first.")
