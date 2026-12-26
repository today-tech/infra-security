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

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import infra.http.MediaType;
import infra.messaging.rsocket.MetadataExtractor;
import infra.util.MimeType;
import infra.util.MimeTypeUtils;
import infra.util.RouteMatcher;

import java.util.Collections;
import java.util.Map;

import infra.security.rsocket.api.PayloadExchange;
import infra.security.rsocket.api.PayloadExchangeType;
import infra.security.rsocket.core.DefaultPayloadExchange;
import io.rsocket.Payload;
import io.rsocket.metadata.WellKnownMimeType;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.BDDMockito.given;

/**
 * @author Rob Winch
 */
@ExtendWith(MockitoExtension.class)
public class RoutePayloadExchangeMatcherTests {

  static final MimeType COMPOSITE_METADATA = MimeTypeUtils
          .parseMimeType(WellKnownMimeType.MESSAGE_RSOCKET_COMPOSITE_METADATA.getString());

  @Mock
  private MetadataExtractor metadataExtractor;

  @Mock
  private RouteMatcher routeMatcher;

  private PayloadExchange exchange;

  @Mock
  private Payload payload;

  @Mock
  private RouteMatcher.Route route;

  private String pattern;

  private RoutePayloadExchangeMatcher matcher;

  @BeforeEach
  public void setup() {
    this.pattern = "a.b";
    this.matcher = new RoutePayloadExchangeMatcher(this.metadataExtractor, this.routeMatcher, this.pattern);
    this.exchange = new DefaultPayloadExchange(PayloadExchangeType.REQUEST_CHANNEL, this.payload,
            COMPOSITE_METADATA, MediaType.APPLICATION_JSON);
  }

  @Test
  public void matchesWhenNoRouteThenNotMatch() {
    given(this.metadataExtractor.extract(any(), any())).willReturn(Collections.emptyMap());
    PayloadExchangeMatcher.MatchResult result = this.matcher.matches(this.exchange).block();
    assertThat(result.isMatch()).isFalse();
  }

  @Test
  public void matchesWhenNotMatchThenNotMatch() {
    String route = "route";
    given(this.metadataExtractor.extract(any(), any()))
            .willReturn(Collections.singletonMap(MetadataExtractor.ROUTE_KEY, route));
    PayloadExchangeMatcher.MatchResult result = this.matcher.matches(this.exchange).block();
    assertThat(result.isMatch()).isFalse();
  }

  @Test
  public void matchesWhenMatchAndNoVariablesThenMatch() {
    String route = "route";
    given(this.metadataExtractor.extract(any(), any()))
            .willReturn(Collections.singletonMap(MetadataExtractor.ROUTE_KEY, route));
    given(this.routeMatcher.parseRoute(any())).willReturn(this.route);
    given(this.routeMatcher.matchAndExtract(any(), any())).willReturn(Collections.emptyMap());
    PayloadExchangeMatcher.MatchResult result = this.matcher.matches(this.exchange).block();
    assertThat(result.isMatch()).isTrue();
  }

  @Test
  public void matchesWhenMatchAndVariablesThenMatchAndVariables() {
    String route = "route";
    Map<String, String> variables = Collections.singletonMap("a", "b");
    given(this.metadataExtractor.extract(any(), any()))
            .willReturn(Collections.singletonMap(MetadataExtractor.ROUTE_KEY, route));
    given(this.routeMatcher.parseRoute(any())).willReturn(this.route);
    given(this.routeMatcher.matchAndExtract(any(), any())).willReturn(variables);
    PayloadExchangeMatcher.MatchResult result = this.matcher.matches(this.exchange).block();
    assertThat(result.isMatch()).isTrue();
    assertThat(result.getVariables()).containsAllEntriesOf(variables);
  }

}
