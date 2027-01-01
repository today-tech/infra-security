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

// Modifications Copyright 2026 - 2027 the TODAY authors.

package infra.security.rsocket.util.matcher;

import org.jspecify.annotations.Nullable;

import java.util.Collections;
import java.util.HashMap;
import java.util.Map;

import infra.security.rsocket.api.PayloadExchange;
import reactor.core.publisher.Mono;

/**
 * An interface for determining if a {@link PayloadExchangeMatcher} matches.
 *
 * @author Rob Winch
 */
public interface PayloadExchangeMatcher {

  /**
   * Determines if a request matches or not
   */
  Mono<MatchResult> matches(PayloadExchange exchange);

  /**
   * The result of matching
   */
  final class MatchResult {

    private final boolean match;

    private final @Nullable Map<String, Object> variables;

    private MatchResult(boolean match, @Nullable Map<String, Object> variables) {
      this.match = match;
      this.variables = variables;
    }

    public boolean isMatch() {
      return this.match;
    }

    /**
     * Gets potential variables and their values
     *
     * @return the variables extracted from the payload, if any
     */
    public @Nullable Map<String, Object> getVariables() {
      return this.variables;
    }

    /**
     * Creates an instance of {@link MatchResult} that is a match with no variables
     *
     * @return a successful match with no variables
     */
    public static Mono<MatchResult> match() {
      return match(Collections.emptyMap());
    }

    /**
     *
     * Creates an instance of {@link MatchResult} that is a match with the specified
     * variables
     *
     * @param variables the variables extracted from the payload
     * @return a successful match containing the supplied variables
     */
    public static Mono<MatchResult> match(Map<String, ? extends Object> variables) {
      MatchResult result = new MatchResult(true, (variables != null) ? new HashMap<>(variables) : null);
      return Mono.just(result);
    }

    /**
     * Creates an instance of {@link MatchResult} that is not a match.
     *
     * @return a result indicating that the payload did not match
     */
    public static Mono<MatchResult> notMatch() {
      return Mono.just(new MatchResult(false, Collections.emptyMap()));
    }

  }

}
