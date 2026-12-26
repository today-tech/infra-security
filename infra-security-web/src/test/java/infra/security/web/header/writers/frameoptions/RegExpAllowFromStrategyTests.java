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

package infra.security.web.header.writers.frameoptions;

import org.junit.jupiter.api.Test;

import java.util.regex.PatternSyntaxException;

import infra.web.mock.MockRequest;
import infra.web.mock.MockServerHttpExchange;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

/**
 * @author Marten Deinum
 */
public class RegExpAllowFromStrategyTests {

  @Test
  public void invalidRegularExpressionShouldLeadToException() {
    assertThatExceptionOfType(PatternSyntaxException.class).isThrownBy(() -> new RegExpAllowFromStrategy("[a-z"));
  }

  @Test
  public void nullRegularExpressionShouldLeadToException() {
    assertThatIllegalArgumentException().isThrownBy(() -> new RegExpAllowFromStrategy(null));
  }

  @Test
  public void subdomainMatchingRegularExpression() {
    RegExpAllowFromStrategy strategy = new RegExpAllowFromStrategy("^https://([a-z0-9]*?\\.)test\\.com");
    strategy.setAllowFromParameterName("from");
    MockRequest request = new MockRequest();
    request.setParameter("from", "https://www.test.com");
    String result1 = strategy.getAllowFromValue(new MockServerHttpExchange(request));
    assertThat(result1).isEqualTo("https://www.test.com");
    request.setParameter("from", "https://www.test.com");
    String result2 = strategy.getAllowFromValue(new MockServerHttpExchange(request));
    assertThat(result2).isEqualTo("https://www.test.com");
    request.setParameter("from", "https://test.foobar.com");
    String result3 = strategy.getAllowFromValue(new MockServerHttpExchange(request));
    assertThat(result3).isEqualTo("DENY");
  }

  @Test
  public void noParameterShouldDeny() {
    RegExpAllowFromStrategy strategy = new RegExpAllowFromStrategy("^https://([a-z0-9]*?\\.)test\\.com");
    MockRequest request = new MockRequest();
    String result1 = strategy.getAllowFromValue(new MockServerHttpExchange(request));
    assertThat(result1).isEqualTo("DENY");
  }

}
