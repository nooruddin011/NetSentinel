FROM nginx:1.27-alpine
RUN apk add --no-cache python3
COPY lab/mitigation_agent.py /opt/netsentinel/mitigation_agent.py
CMD ["python3", "/opt/netsentinel/mitigation_agent.py"]
