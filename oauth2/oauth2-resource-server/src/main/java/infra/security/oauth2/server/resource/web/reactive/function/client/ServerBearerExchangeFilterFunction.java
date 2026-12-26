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

package infra.security.oauth2.server.resource.web.reactive.function.client;

import infra.security.core.Authentication;
import infra.security.core.context.ReactiveSecurityContextHolder;
import infra.security.oauth2.core.OAuth2Token;
import infra.util.Assert;
import infra.webclient.ClientRequest;
import infra.webclient.ClientResponse;
import infra.webclient.ExchangeFilterFunction;
import infra.webclient.ExchangeFunction;
import reactor.core.publisher.Mono;

/**
 * An {@link ExchangeFilterFunction} that adds the
 * <a href="https://tools.ietf.org/html/rfc6750#section-1.2" target="_blank">Bearer
 * Token</a> from an existing {@link OAuth2Token} tied to the current
 * {@link Authentication}.
 * <p>
 * Suitable for Reactive applications, applying it to a typical
 * {@link infra.webclient.WebClient} configuration:
 *
 * <pre>
 *
 *  &#64;Bean
 *  WebClient webClient() {
 *      ServerBearerExchangeFilterFunction bearer = new ServerBearerExchangeFilterFunction();
 *      return WebClient.builder()
 *              .filter(bearer).build();
 *  }
 * </pre>
 *
 * @author Josh Cummings
 */
public final class ServerBearerExchangeFilterFunction implements ExchangeFilterFunction {

  @Override
  public Mono<ClientResponse> filter(ClientRequest request, ExchangeFunction next) {
    return oauth2Token().map((token) -> bearer(request, token))
            .defaultIfEmpty(request)
            .flatMap(next::exchange);
  }

  private Mono<OAuth2Token> oauth2Token() {
    return currentAuthentication()
            .filter((authentication) -> authentication.getCredentials() != null
                    && authentication.getCredentials() instanceof OAuth2Token)
            .map((authentication) -> {
              Object credentials = authentication.getCredentials();
              Assert.notNull(credentials, "credentials is required");
              return (OAuth2Token) credentials;
            });
  }

  private Mono<Authentication> currentAuthentication() {
    return ReactiveSecurityContextHolder.getContext().flatMap((ctx) -> Mono.justOrEmpty(ctx.getAuthentication()));
  }

  private ClientRequest bearer(ClientRequest request, OAuth2Token token) {
    return ClientRequest.from(request)
            .headers((headers) -> headers.setBearerAuth(token.getTokenValue()))
            .build();
  }

}
