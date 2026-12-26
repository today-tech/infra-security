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

package infra.security.rsocket.authentication;

import infra.messaging.rsocket.DefaultMetadataExtractor;
import infra.messaging.rsocket.MetadataExtractor;
import infra.util.MimeType;
import infra.util.MimeTypeUtils;

import infra.security.authentication.UsernamePasswordAuthenticationToken;
import infra.security.core.Authentication;
import infra.security.rsocket.api.PayloadExchange;
import infra.security.rsocket.metadata.BasicAuthenticationDecoder;
import infra.security.rsocket.metadata.UsernamePasswordMetadata;
import io.rsocket.metadata.WellKnownMimeType;
import reactor.core.publisher.Mono;

/**
 * Converts from the {@link PayloadExchange} to a
 * {@link UsernamePasswordAuthenticationToken} by extracting
 * {@link UsernamePasswordMetadata#BASIC_AUTHENTICATION_MIME_TYPE} from the metadata.
 *
 * @author Rob Winch
 * @deprecated please use {@link AuthenticationPayloadExchangeConverter} instead
 */
@Deprecated
public class BasicAuthenticationPayloadExchangeConverter implements PayloadExchangeAuthenticationConverter {

  private MimeType metadataMimetype = MimeTypeUtils
          .parseMimeType(WellKnownMimeType.MESSAGE_RSOCKET_COMPOSITE_METADATA.getString());

  private MetadataExtractor metadataExtractor = createDefaultExtractor();

  @Override
  public Mono<Authentication> convert(PayloadExchange exchange) {
    return Mono.fromCallable(() -> this.metadataExtractor.extract(exchange.getPayload(), this.metadataMimetype))
            .flatMap((metadata) -> Mono
                    .justOrEmpty(metadata.get(UsernamePasswordMetadata.BASIC_AUTHENTICATION_MIME_TYPE.toString())))
            .cast(UsernamePasswordMetadata.class)
            .map((credentials) -> UsernamePasswordAuthenticationToken.unauthenticated(credentials.getUsername(),
                    credentials.getPassword()));
  }

  private static MetadataExtractor createDefaultExtractor() {
    DefaultMetadataExtractor result = new DefaultMetadataExtractor(new BasicAuthenticationDecoder());
    result.metadataToExtract(UsernamePasswordMetadata.BASIC_AUTHENTICATION_MIME_TYPE,
            UsernamePasswordMetadata.class, (String) null);
    return result;
  }

}
