# Run in the VS Code terminal:  streamlit run dashboard.py

# %% Cell 1: imports
import pandas as pd
import streamlit as st
from scapy.all import sniff, IP, TCP, UDP, ICMP

# %% Cell 2: page title and settings
st.set_page_config(page_title="DDoS Traffic Monitor", layout="wide")
st.title("DDoS Traffic Monitor")

limit = st.sidebar.slider("Alert if packets per second are above", 10, 2000, 300)
window = st.sidebar.slider("Window size (seconds)", 1, 10, 3)
total = st.sidebar.slider("Number of windows", 1, 30, 10)

if "history" not in st.session_state:
    st.session_state.history = []


# %% Cell 3: turn one window of packets into features
def get_features(packets):
    ip_packets = [p for p in packets if IP in p]
    count = len(ip_packets)
    total_size = sum(len(p) for p in ip_packets)
    rate = count / window
    return {
        "time": pd.Timestamp.now().strftime("%H:%M:%S"),
        "packets": count,
        "packets_per_sec": round(rate, 1),
        "avg_size": round(total_size / count, 1) if count else 0,
        "TCP": sum(TCP in p for p in ip_packets),
        "UDP": sum(UDP in p for p in ip_packets),
        "ICMP": sum(ICMP in p for p in ip_packets),
        "status": "Suspicious" if rate > limit else "Normal",
    }


# %% Cell 4: buttons and empty spaces on the page
left, right = st.columns(2)
start = left.button("Start monitoring")
if right.button("Clear history"):
    st.session_state.history = []

screen = st.empty()


# %% Cell 5: draw the dashboard
def draw():
    if not st.session_state.history:
        screen.info("Click Start monitoring to capture traffic.")
        return

    df = pd.DataFrame(st.session_state.history)
    last = df.iloc[-1]

    with screen.container():
        a, b, c = st.columns(3)
        a.metric("Packets per second", last["packets_per_sec"])
        b.metric("Average size (bytes)", last["avg_size"])
        c.metric("Status", last["status"])

        if last["status"] == "Suspicious":
            st.error("Alert: traffic is above your limit.")
        else:
            st.success("Traffic is below your limit.")

        st.subheader("Traffic over time")
        st.line_chart(df, x="time", y="packets_per_sec")

        st.subheader("Protocols")
        st.bar_chart(df, x="time", y=["TCP", "UDP", "ICMP"])

        st.subheader("History")
        st.dataframe(df)


# %% Cell 6: capture and update
draw()

if start:
    for i in range(total):
        packets = sniff(timeout=window)
        st.session_state.history.append(get_features(packets))
        draw()
