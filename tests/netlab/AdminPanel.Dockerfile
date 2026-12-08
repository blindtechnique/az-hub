ARG AWG_IMAGE
ARG NET_IMAGE
FROM ${AWG_IMAGE} AS awg
FROM ${NET_IMAGE}
COPY --from=awg /usr/local/bin/awg* /usr/local/bin/
COPY --from=awg /usr/local/bin/amneziawg-go /usr/local/bin/
COPY --from=awg /usr/bin/wg /usr/bin/
RUN sed -i 's/\r$//' /usr/local/bin/awg-quick
RUN python3 -m pip install --break-system-packages --only-binary=:all: Pillow==12.1.1
COPY backend/requirements.txt /tmp/requirements.txt
RUN pip download --timeout 50 --retries 3 --only-binary=:all: -d /wheels -r /tmp/requirements.txt pip
RUN curl -fsSL --retry 3 https://registry.npmjs.org/node-linux-x64/-/node-linux-x64-24.11.1.tgz -o /tmp/node.tgz && tar xzf /tmp/node.tgz -C /usr/local --strip-components=1 package/bin/node && mkdir /npm && curl -fsSL --retry 3 https://registry.npmjs.org/npm/-/npm-11.6.2.tgz -o /tmp/npm.tgz && tar xzf /tmp/npm.tgz -C /npm --strip-components=1 && ln -s /npm/bin/npm-cli.js /usr/local/bin/npm
COPY . /opt/AdminPanelAZ
WORKDIR /opt/AdminPanelAZ/frontend
RUN npm ci --no-audit --no-fund --fetch-retries=2 && npm run build:all
WORKDIR /opt/AdminPanelAZ
