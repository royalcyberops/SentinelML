FROM python:3.12-slim
WORKDIR /opt/sentinelml
COPY pyproject.toml ./
COPY src ./src
RUN pip install --no-cache-dir . && useradd --create-home analyst && mkdir /state && chown analyst /state
RUN chmod -R a+rX /opt/sentinelml
USER analyst
ENV SENTINELML_STATE=/state
EXPOSE 8501
CMD ["sh","-c","python -m sentinelml demo >/dev/null && exec streamlit run src/sentinelml/app/dashboard.py --server.address=0.0.0.0 --server.port=8501 --browser.gatherUsageStats=false"]

