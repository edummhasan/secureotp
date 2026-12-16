# The virtual GSM network in one container (for Windows/macOS with Docker Desktop, or any Linux):
#   docker compose up --build        (in lab/virtual-gsm)
# Publishes SMPP 2775 (ESME sotp / sotp) and the phones' VTY ports 4247.. on localhost, so FieldLabDemo and
# VirtualGsmTest run unchanged from Eclipse on the host. Nothing is transmitted on radio.
FROM ubuntu:24.04
COPY patches /lab/patches
COPY build-osmocom.sh /lab/
RUN /lab/build-osmocom.sh && rm -rf /var/lib/apt/lists/* /opt/osmocom/src
COPY config /lab/config
COPY start-core.sh start-phone.sh run-lab.sh stop.sh /lab/
ENV PUBLIC_IP=0.0.0.0 PHONES=2
EXPOSE 2775 4247 4248 4249 4250
CMD ["/bin/bash", "-c", "/lab/run-lab.sh $PHONES && tail -F /tmp/vgsm/msc.log"]
