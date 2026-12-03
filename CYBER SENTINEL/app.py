import streamlit as st
import pandas as pd
from datetime import datetime
from monitor import collect_connections, analyze_connections
from database import init_db, save_events, load_events, clear_events

st.set_page_config(page_title="CYBER SENTINEL", page_icon="🛡️", layout="wide")
st.markdown("""
<style>
.stApp{background:linear-gradient(135deg,#07111f,#0b1730 55%,#10102a);color:#e5f3ff}
[data-testid="stMetric"]{background:rgba(12,32,58,.75);border:1px solid #17466b;padding:16px;border-radius:12px}
h1,h2,h3{color:#58d5ff}
div.stButton>button{background:#087ea4;color:white;border:0;border-radius:8px}
</style>
""", unsafe_allow_html=True)

init_db()
st.title("🛡️ CYBER SENTINEL")
st.caption("Local Network Security Monitor • Python + Streamlit + SQLite")
st.info("Memantau jadual sambungan rangkaian pada komputer ini sahaja. Ini alat pembelajaran asas, bukan pengganti firewall atau IDS profesional.")

with st.sidebar:
    st.header("⚙️ Control Panel")
    st.write("Monitoring mode: **Local device**")
    st.write("Detection rules:")
    st.write("- 10 atau lebih IP remote unik")
    st.write("- Port destinasi luar biasa")
    st.caption("Sesetengah sambungan mungkin memerlukan kebenaran Administrator/root.")
    st.button("🔄 Refresh monitoring")

connections = collect_connections()
alerts = analyze_connections(connections)
save_events(alerts)

total = len(connections)
remote_ips = len({x["Remote IP"] for x in connections if x["Remote IP"] != "-"})
established = sum(x["Status"] == "ESTABLISHED" for x in connections)

a,b,c,d = st.columns(4)
a.metric("Connections", total)
b.metric("Remote IPs", remote_ips)
c.metric("Established", established)
d.metric("Alerts", len(alerts))

st.divider()
left,right = st.columns([1.6,1])
with left:
    st.subheader("🌐 Connection Overview")
    if connections:
        st.dataframe(pd.DataFrame(connections), use_container_width=True, hide_index=True)
    else:
        st.warning("Tiada sambungan dapat dibaca. Cuba jalankan terminal sebagai Administrator/root.")
with right:
    st.subheader("🚨 Security Alerts")
    if alerts:
        for x in alerts:
            st.warning(f'**{x["severity"]} — {x["title"]}**\\n\\n{x["details"]}')
    else:
        st.success("Tiada petunjuk mencurigakan dikesan berdasarkan peraturan asas.")

st.divider()
st.subheader("📜 Alert History")
history = load_events()
if history:
    st.dataframe(pd.DataFrame(history, columns=["Time","Severity","Title","Details"]), use_container_width=True, hide_index=True)
else:
    st.caption("Belum ada alert direkodkan.")

if st.button("🗑️ Clear history"):
    clear_events()
    st.rerun()

st.caption("Last checked: " + datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
with st.expander("ℹ️ Tentang pengesanan"):
    st.write("""
    - Banyak IP remote: memberi amaran apabila sekurang-kurangnya 10 alamat IP remote unik kelihatan.
    - Port luar biasa: menandakan port yang tiada dalam senarai port lazim untuk semakan.
    - Amaran ialah petunjuk heuristik, bukan bukti serangan.
    - Aplikasi hanya membaca sambungan komputer sendiri; ia tidak mengimbas peranti lain.
    """)
