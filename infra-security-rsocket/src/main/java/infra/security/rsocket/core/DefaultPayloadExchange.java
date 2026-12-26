/*
 * Copyright 2004-present the original author or authors.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package infra.security.rsocket.core;

import infra.util.Assert;
import infra.util.MimeType;

import infra.security.rsocket.api.PayloadExchange;
import infra.security.rsocket.api.PayloadExchangeType;
import io.rsocket.Payload;

/**
 * Default implementation of {@link PayloadExchange}
 *
 * @author Rob Winch
 */
public class DefaultPayloadExchange implements PayloadExchange {

  private final PayloadExchangeType type;

  private final Payload payload;

  private final MimeType metadataMimeType;

  private final MimeType dataMimeType;

  public DefaultPayloadExchange(PayloadExchangeType type, Payload payload, MimeType metadataMimeType,
          MimeType dataMimeType) {
    Assert.notNull(type, "type is required");
    Assert.notNull(payload, "payload is required");
    Assert.notNull(metadataMimeType, "metadataMimeType is required");
    Assert.notNull(dataMimeType, "dataMimeType is required");
    this.type = type;
    this.payload = payload;
    this.metadataMimeType = metadataMimeType;
    this.dataMimeType = dataMimeType;
  }

  @Override
  public PayloadExchangeType getType() {
    return this.type;
  }

  @Override
  public Payload getPayload() {
    return this.payload;
  }

  @Override
  public MimeType getMetadataMimeType() {
    return this.metadataMimeType;
  }

  @Override
  public MimeType getDataMimeType() {
    return this.dataMimeType;
  }

}
