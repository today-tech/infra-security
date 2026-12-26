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

package infra.security.web.access.expression;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.util.Collections;
import java.util.Map;

import infra.expression.EvaluationContext;
import infra.expression.spel.support.StandardEvaluationContext;
import infra.security.web.FilterInvocation;
import infra.web.ServerHttpExchange;
import infra.web.mock.MockFilterChain;
import infra.web.mock.MockRequest;
import infra.web.mock.MockServerHttpExchange;
import infra.web.mock.MockResponse;

import static infra.security.web.servlet.TestMockHttpServletRequests.get;
import static org.assertj.core.api.Assertions.assertThat;

/**
 * @author Rob Winch
 *
 */
public class AbstractVariableEvaluationContextPostProcessorTests {

  static final String KEY = "a";
  static final String VALUE = "b";

  VariableEvaluationContextPostProcessor processor;

  FilterInvocation invocation;

  MockRequest request;

  MockResponse response;

  EvaluationContext context;

  @BeforeEach
  public void setup() {
    this.processor = new VariableEvaluationContextPostProcessor();
    this.request = get("/").build();
    this.response = new MockResponse();
    this.invocation = new FilterInvocation(new MockServerHttpExchange(request, response), new MockFilterChain());
    this.context = new StandardEvaluationContext();
  }

  @Test
  public void extractVariables() {
    this.context = this.processor.postProcess(this.context, this.invocation);
    assertThat(this.context.lookupVariable(KEY)).isEqualTo(VALUE);
  }

  @Test
  public void extractVariablesOnlyUsedOnce() {
    this.context = this.processor.postProcess(this.context, this.invocation);
    assertThat(this.context.lookupVariable(KEY)).isEqualTo(VALUE);
    this.processor.results = Collections.emptyMap();
    assertThat(this.context.lookupVariable(KEY)).isEqualTo(VALUE);
  }

  static class VariableEvaluationContextPostProcessor extends AbstractVariableEvaluationContextPostProcessor {

    Map<String, String> results = Collections.singletonMap(KEY, VALUE);

    @Override
    protected Map<String, String> extractVariables(ServerHttpExchange request) {
      return this.results;
    }

  }

}
