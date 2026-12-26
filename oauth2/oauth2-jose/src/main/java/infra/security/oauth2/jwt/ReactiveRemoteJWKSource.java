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

package infra.security.oauth2.jwt;

import com.nimbusds.jose.RemoteKeySourceException;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKMatcher;
import com.nimbusds.jose.jwk.JWKSelector;
import com.nimbusds.jose.jwk.JWKSet;

import org.jspecify.annotations.Nullable;

import java.text.ParseException;
import java.util.Collections;
import java.util.List;
import java.util.Set;
import java.util.concurrent.atomic.AtomicReference;

import infra.util.Assert;
import infra.webclient.WebClient;
import reactor.core.publisher.Mono;

/**
 * @author Rob Winch
 */
class ReactiveRemoteJWKSource implements ReactiveJWKSource {

  /**
   * The cached JWK set.
   */
  private final AtomicReference<Mono<JWKSet>> cachedJWKSet = new AtomicReference<>(Mono.empty());

  /**
   * The cached JWK set URL.
   */
  private final AtomicReference<String> cachedJwkSetUrl = new AtomicReference<>();

  private WebClient webClient = WebClient.create();

  private final Mono<String> jwkSetUrlProvider;

  ReactiveRemoteJWKSource(String jwkSetURL) {
    Assert.hasText(jwkSetURL, "jwkSetURL cannot be empty");
    this.jwkSetUrlProvider = Mono.just(jwkSetURL);
  }

  ReactiveRemoteJWKSource(Mono<String> jwkSetUrlProvider) {
    Assert.notNull(jwkSetUrlProvider, "jwkSetUrlProvider is required");
    this.jwkSetUrlProvider = Mono.fromCallable(this.cachedJwkSetUrl::get)
            .switchIfEmpty(Mono.defer(() -> jwkSetUrlProvider.doOnNext(this.cachedJwkSetUrl::set)));
  }

  @Override
  public Mono<List<JWK>> get(JWKSelector jwkSelector) {
    // @formatter:off
		return this.cachedJWKSet.get()
				.switchIfEmpty(Mono.defer(this::getJWKSet))
				.flatMap((jwkSet) -> get(jwkSelector, jwkSet))
				.switchIfEmpty(Mono.defer(() -> getJWKSet()
						.map(jwkSelector::select))
				);
		// @formatter:on
  }

  private Mono<List<JWK>> get(JWKSelector jwkSelector, JWKSet jwkSet) {
    return Mono.defer(() -> {
      // Run the selector on the JWK set
      List<JWK> matches = jwkSelector.select(jwkSet);
      if (!matches.isEmpty()) {
        // Success
        return Mono.just(matches);
      }
      // Refresh the JWK set if the sought key ID is not in the cached JWK set
      // Looking for JWK with specific ID?
      String soughtKeyID = getFirstSpecifiedKeyID(jwkSelector.getMatcher());
      if (soughtKeyID == null) {
        // No key ID specified, return no matches
        return Mono.just(Collections.emptyList());
      }
      if (jwkSet.getKeyByKeyId(soughtKeyID) != null) {
        // The key ID exists in the cached JWK set, matching
        // failed for some other reason, return no matches
        return Mono.just(Collections.emptyList());
      }
      return Mono.empty();
    });
  }

  /**
   * Updates the cached JWK set from the configured URL.
   *
   * @return The updated JWK set.
   * @throws RemoteKeySourceException If JWK retrieval failed.
   */
  private Mono<JWKSet> getJWKSet() {
    // @formatter:off
		return this.jwkSetUrlProvider
				.flatMap((jwkSetURL) -> this.webClient.get()
					.uri(jwkSetURL)
					.retrieve()
					.bodyToMono(String.class)
				)
				.map(this::parse)
				.doOnNext((jwkSet) -> this.cachedJWKSet
					.set(Mono.just(jwkSet))
				)
				.cache();
		// @formatter:on
  }

  private JWKSet parse(String body) {
    try {
      return JWKSet.parse(body);
    }
    catch (ParseException ex) {
      throw new RuntimeException(ex);
    }
  }

  /**
   * Returns the first specified key ID (kid) for a JWK matcher.
   *
   * @param jwkMatcher The JWK matcher. Must not be {@code null}.
   * @return The first key ID, {@code null} if none.
   */
  protected static @Nullable String getFirstSpecifiedKeyID(final JWKMatcher jwkMatcher) {
    Set<String> keyIDs = jwkMatcher.getKeyIDs();
    if (keyIDs == null || keyIDs.isEmpty()) {
      return null;
    }
    return keyIDs.iterator().next();
  }

  void setWebClient(WebClient webClient) {
    this.webClient = webClient;
  }

}
