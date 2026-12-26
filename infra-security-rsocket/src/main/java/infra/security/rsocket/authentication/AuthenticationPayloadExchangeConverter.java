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

import org.jspecify.annotations.Nullable;
import infra.core.codec.ByteArrayDecoder;
import infra.messaging.rsocket.DefaultMetadataExtractor;
import infra.messaging.rsocket.MetadataExtractor;
import infra.security.oauth2.server.resource.authentication.BearerTokenAuthenticationToken;
import infra.util.MimeType;
import infra.util.MimeTypeUtils;

import java.nio.charset.StandardCharsets;
import java.util.Map;

import infra.security.authentication.UsernamePasswordAuthenticationToken;
import infra.security.core.Authentication;
import infra.security.rsocket.api.PayloadExchange;
import io.netty.buffer.ByteBuf;
import io.netty.buffer.ByteBufAllocator;
import io.rsocket.metadata.AuthMetadataCodec;
import io.rsocket.metadata.WellKnownAuthType;
import io.rsocket.metadata.WellKnownMimeType;
import reactor.core.publisher.Mono;

/**
 * Converts from the {@link PayloadExchange} for <a href=
 * "https://github.com/rsocket/rsocket/blob/5920ed374d008abb712cb1fd7c9d91778b2f4a68/Extensions/Security/Authentication.md">Authentication
 * Extension</a>. For <a href=
 * "https://github.com/rsocket/rsocket/blob/5920ed374d008abb712cb1fd7c9d91778b2f4a68/Extensions/Security/Simple.md">Simple</a>
 * a {@link UsernamePasswordAuthenticationToken} is returned. For <a href=
 * "https://github.com/rsocket/rsocket/blob/5920ed374d008abb712cb1fd7c9d91778b2f4a68/Extensions/Security/Bearer.md">Bearer</a>
 * a {@link BearerTokenAuthenticationToken} is returned.
 *
 * @author Rob Winch
 */
public class AuthenticationPayloadExchangeConverter implements PayloadExchangeAuthenticationConverter {

  private static final MimeType COMPOSITE_METADATA_MIME_TYPE = MimeTypeUtils
          .parseMimeType(WellKnownMimeType.MESSAGE_RSOCKET_COMPOSITE_METADATA.getString());

  private static final MimeType AUTHENTICATION_MIME_TYPE = MimeTypeUtils
          .parseMimeType(WellKnownMimeType.MESSAGE_RSOCKET_AUTHENTICATION.getString());

  private final MetadataExtractor metadataExtractor = createDefaultExtractor();

  @Override
  public Mono<Authentication> convert(PayloadExchange exchange) {
    return Mono
            .fromCallable(() -> this.metadataExtractor.extract(exchange.getPayload(),
                    AuthenticationPayloadExchangeConverter.COMPOSITE_METADATA_MIME_TYPE))
            .flatMap((metadata) -> Mono.justOrEmpty(authentication(metadata)));
  }

  private @Nullable Authentication authentication(Map<String, Object> metadata) {
    byte[] authenticationMetadata = (byte[]) metadata.get("authentication");
    if (authenticationMetadata == null) {
      return null;
    }
    ByteBuf rawAuthentication = ByteBufAllocator.DEFAULT.buffer();
    try {
      rawAuthentication.writeBytes(authenticationMetadata);
      if (!AuthMetadataCodec.isWellKnownAuthType(rawAuthentication)) {
        return null;
      }
      WellKnownAuthType wellKnownAuthType = AuthMetadataCodec.readWellKnownAuthType(rawAuthentication);
      if (WellKnownAuthType.SIMPLE.equals(wellKnownAuthType)) {
        return simple(rawAuthentication);
      }
      if (WellKnownAuthType.BEARER.equals(wellKnownAuthType)) {
        return bearer(rawAuthentication);
      }
      throw new IllegalArgumentException("Unknown Mime Type " + wellKnownAuthType);
    }
    finally {
      rawAuthentication.release();
    }
  }

  private Authentication simple(ByteBuf rawAuthentication) {
    ByteBuf rawUsername = AuthMetadataCodec.readUsername(rawAuthentication);
    String username = rawUsername.toString(StandardCharsets.UTF_8);
    ByteBuf rawPassword = AuthMetadataCodec.readPassword(rawAuthentication);
    String password = rawPassword.toString(StandardCharsets.UTF_8);
    return UsernamePasswordAuthenticationToken.unauthenticated(username, password);
  }

  private Authentication bearer(ByteBuf rawAuthentication) {
    char[] rawToken = AuthMetadataCodec.readBearerTokenAsCharArray(rawAuthentication);
    String token = new String(rawToken);
    return new BearerTokenAuthenticationToken(token);
  }

  private static MetadataExtractor createDefaultExtractor() {
    DefaultMetadataExtractor result = new DefaultMetadataExtractor(new ByteArrayDecoder());
    result.metadataToExtract(AUTHENTICATION_MIME_TYPE, byte[].class, "authentication");
    return result;
  }

}
