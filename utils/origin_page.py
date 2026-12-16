import pandas as pd
import plotly.graph_objects as go
import streamlit as st
from .theme import style_figure, COLORS
from .brand import report_csv


def render(meta, alerts):
    st.write('Find the source addresses recorded in your capture and inspect where their packets were sent.')
    st.info('Source IPs describe the captured traffic. NAT, proxies and spoofing can hide the original sender. Ethernet MAC addresses identify a device on the captured link, which may be a router. Physical location and the complete route are unavailable from these headers alone.')
    origin = meta.get('origin')
    if not origin or not origin['sources']:
        st.warning('Upload a PCAP, PCAPNG or packet CSV containing source and destination IPs above. Older scans need to be analyzed again. The supplied UNSW-NB15 and KDD feature datasets contain no source IPs to trace.')
        return
    sources = origin['sources']
    for col,label,value in zip(st.columns(3),['Observed source IPs','Analyzed packets','Sources with rule alerts'],
                               [len(sources),sum(s['packets'] for s in sources),sum(s['alerts']>0 for s in sources)]):
        col.metric(label,f'{value:,}')
    search = st.text_input('Search source IP',placeholder='Enter an IPv4 or IPv6 address, or part of one').strip()
    only_alerts = st.checkbox('Only sources with rule alerts')
    filtered = [s for s in sources if search.lower() in s['src_ip'].lower() and (not only_alerts or s['alerts'])]
    rows = [dict(Source=s['src_ip'], Scope=s['scope'], Packets=s['packets'], Bytes=s['bytes'],
                 Destinations=len(s['destinations']), Alerts=s['alerts'],
                 **{'Suspicious packets':s['suspicious_packets'], 'Source MACs':', '.join(s['source_macs']) or 'Unavailable',
                    'First seen (UTC)':s['first_seen'], 'Last seen (UTC)':s['last_seen']}) for s in filtered]
    st.subheader('Observed packet origins')
    st.caption(f'Showing {min(100,len(rows)):,} of {len(rows):,} matching sources, ordered by packet count. Search narrows the full source list.')
    if not rows:
        st.info('No sources match the filter.')
        return
    frame = pd.DataFrame(rows)
    st.dataframe(frame.head(100),hide_index=True,width='stretch')
    st.download_button('Export matching origins',report_csv(frame,'Packet origins'),'NetShield_packet_origins.csv','text/csv')
    src = st.selectbox('Inspect source IP',[s['src_ip'] for s in filtered[:100]])
    source = next(s for s in filtered if s['src_ip']==src)
    st.subheader(f'Source details · {src}')
    st.write(f"Address scope · {source['scope']}")
    st.write('Observed source MACs · '+(', '.join(source['source_macs']) or 'Unavailable for this input'))
    st.write('Observed TTL / hop-limit values · '+(', '.join(source['ttl_hop_limits']) or 'Unavailable for this input'))
    st.caption('TTL and hop-limit values are observations at the capture point. They do not identify the number of hops already traveled.')
    destinations = list(source['destinations'].items())
    if destinations:
        labels = ['Source '+src]+['Destination '+dst for dst,_ in destinations[:20]]
        fig = go.Figure(go.Sankey(node=dict(label=labels,color=[COLORS[0]]+[COLORS[1]]*(len(labels)-1)),
                                 link=dict(source=[0]*(len(labels)-1),target=list(range(1,len(labels))),
                                           value=[count for _,count in destinations[:20]],color='rgba(38,132,255,.25)')))
        st.plotly_chart(style_figure(fig),width='stretch',theme=None)
        st.caption('Observed source-to-destination relationships for up to 20 destinations. Intermediate routers are not reconstructed.')
        st.dataframe(pd.DataFrame(destinations,columns=['Destination IP','Packets']),hide_index=True,width='stretch')
    left,right=st.columns(2)
    with left:
        st.write('Protocols')
        st.dataframe(pd.DataFrame(source['protocols'].items(),columns=['Protocol','Packets']),hide_index=True)
    with right:
        st.write('Destination ports')
        st.dataframe(pd.DataFrame(source['ports'].items(),columns=['Port','Packets']),hide_index=True)
    matches = [a for a in alerts if a['src_ip']==src]
    if matches:
        st.subheader('Related rule alerts')
        st.dataframe(pd.DataFrame(matches),hide_index=True,width='stretch')
    samples=[p for p in origin['packet_samples'] if p['src_ip']==src]
    st.subheader('Packet evidence')
    st.caption('Samples are drawn from the first 1,000 accepted packets in the input. Source totals above cover every accepted packet.')
    if samples:
        st.dataframe(pd.DataFrame(samples),hide_index=True,width='stretch')
    else:
        st.info('This source occurs beyond the saved packet sample. Its aggregate evidence is shown above.')
