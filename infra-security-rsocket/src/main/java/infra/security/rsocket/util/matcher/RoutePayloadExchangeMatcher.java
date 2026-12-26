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

package infra.security.rsocket.util.matcher;

import infra.messaging.rsocket.MetadataExtractor;
import infra.util.Assert;
import infra.util.RouteMatcher;

import java.util.Map;
import java.util.Optional;

import infra.security.rsocket.api.PayloadExchange;
import reactor.core.publisher.Mono;

// FIXME: Pay attention to the package this goes into. It requires spring-messaging for the MetadataExtractor.

/**
 * @author Rob Winch
 */
public class RoutePayloadExchangeMatcher implements PayloadExchangeMatcher {

  private final String pattern;

  private final MetadataExtractor metadataExtractor;

  private final RouteMatcher routeMatcher;

  public RoutePayloadExchangeMatcher(MetadataExtractor metadataExtractor, RouteMatcher routeMatcher, String pattern) {
    Assert.notNull(pattern, "pattern is required");
    this.metadataExtractor = metadataExtractor;
    this.routeMatcher = routeMatcher;
    this.pattern = pattern;
  }

  @Override
  public Mono<MatchResult> matches(PayloadExchange exchange) {
    Map<String, Object> metadata = this.metadataExtractor.extract(exchange.getPayload(),
            exchange.getMetadataMimeType());
    return Optional.ofNullable((String) metadata.get(MetadataExtractor.ROUTE_KEY))
            .map(this.routeMatcher::parseRoute)
            .map((route) -> this.routeMatcher.matchAndExtract(this.pattern, route))
            .map(MatchResult::match)
            .orElse(MatchResult.notMatch());
  }

}
