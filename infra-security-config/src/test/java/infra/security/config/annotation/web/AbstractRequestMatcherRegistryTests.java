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

package infra.security.config.annotation.web;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.stream.Stream;

import infra.beans.factory.ObjectProvider;
import infra.context.ApplicationContext;
import infra.context.annotation.Configuration;
import infra.core.ResolvableType;
import infra.http.HttpMethod;
import infra.security.config.ObjectPostProcessor;
import infra.security.config.annotation.web.configuration.EnableWebSecurity;
import infra.security.web.servlet.util.matcher.PathPatternRequestMatcher;
import infra.security.web.util.matcher.RegexRequestMatcher;
import infra.security.web.util.matcher.RequestMatcher;
import infra.web.config.annotation.EnableWebMvc;

import static infra.security.web.servlet.util.matcher.PathPatternRequestMatcher.pathPattern;
import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.mock;

/**
 * Tests for {@link AbstractRequestMatcherRegistry}.
 *
 * @author Joe Grandja
 * @author Marcus Da Coregio
 */
public class AbstractRequestMatcherRegistryTests {

  private static final ObjectPostProcessor<Object> NO_OP_OBJECT_POST_PROCESSOR = new ObjectPostProcessor<Object>() {
    @Override
    public <O> O postProcess(O object) {
      return object;
    }
  };

  private TestRequestMatcherRegistry matcherRegistry;

  private ApplicationContext context;

  @BeforeEach
  public void setUp() {
    this.matcherRegistry = new TestRequestMatcherRegistry();
    this.context = mock(ApplicationContext.class);
    ObjectProvider<ObjectPostProcessor<Object>> postProcessors = mock(ObjectProvider.class);
    ResolvableType type = ResolvableType.forClassWithGenerics(ObjectPostProcessor.class, Object.class);
    ObjectProvider<ObjectPostProcessor<Object>> given = this.context.getBeanProvider(type);
    given(given).willReturn(postProcessors);
    given(postProcessors.get()).willReturn(NO_OP_OBJECT_POST_PROCESSOR);
    given(this.context.getBeanProvider(PathPatternRequestMatcher.Builder.class))
            .willReturn(new SingleObjectProvider<>(PathPatternRequestMatcher.withDefaults()));
    this.matcherRegistry.setApplicationContext(this.context);
  }

  @Test
  public void regexMatchersWhenHttpMethodAndPatternParamsThenReturnRegexRequestMatcherType() {
    List<RequestMatcher> requestMatchers = this.matcherRegistry
            .requestMatchers(new RegexRequestMatcher("/a.*", HttpMethod.GET.name()));
    assertThat(requestMatchers).isNotEmpty();
    assertThat(requestMatchers).hasSize(1);
    assertThat(requestMatchers.get(0)).isExactlyInstanceOf(RegexRequestMatcher.class);
  }

  @Test
  public void regexMatchersWhenPatternParamThenReturnRegexRequestMatcherType() {
    List<RequestMatcher> requestMatchers = this.matcherRegistry
            .requestMatchers(new RegexRequestMatcher("/a.*", null));
    assertThat(requestMatchers).isNotEmpty();
    assertThat(requestMatchers).hasSize(1);
    assertThat(requestMatchers.get(0)).isExactlyInstanceOf(RegexRequestMatcher.class);
  }

  @Test
  public void pathPatternWhenHttpMethodAndPatternParamsThenReturnPathPatternRequestMatcherType() {
    List<RequestMatcher> requestMatchers = this.matcherRegistry
            .requestMatchers(pathPattern(HttpMethod.GET, "/a.*"));
    assertThat(requestMatchers).isNotEmpty();
    assertThat(requestMatchers).hasSize(1);
    assertThat(requestMatchers.get(0)).isExactlyInstanceOf(PathPatternRequestMatcher.class);
  }

  @Test
  public void pathPatternWhenPatternParamThenReturnPathPatternRequestMatcherType() {
    List<RequestMatcher> requestMatchers = this.matcherRegistry.requestMatchers(pathPattern("/a.*"));
    assertThat(requestMatchers).isNotEmpty();
    assertThat(requestMatchers).hasSize(1);
    assertThat(requestMatchers.get(0)).isExactlyInstanceOf(PathPatternRequestMatcher.class);
  }

  @Test
  public void requestMatchersWhenPatternAndMvcPresentThenReturnPathPatternRequestMatcherType() {
    List<RequestMatcher> requestMatchers = this.matcherRegistry.requestMatchers("/path");
    assertThat(requestMatchers).isNotEmpty();
    assertThat(requestMatchers).hasSize(1);
    assertThat(requestMatchers.get(0)).isExactlyInstanceOf(PathPatternRequestMatcher.class);
  }

  @Test
  public void requestMatchersWhenHttpMethodAndPatternAndMvcPresentThenReturnPathPatternRequestMatcherType() {
    List<RequestMatcher> requestMatchers = this.matcherRegistry.requestMatchers(HttpMethod.GET, "/path");
    assertThat(requestMatchers).isNotEmpty();
    assertThat(requestMatchers).hasSize(1);
    assertThat(requestMatchers.get(0)).isExactlyInstanceOf(PathPatternRequestMatcher.class);
  }

  @Test
  public void requestMatchersWhenHttpMethodAndMvcPresentThenReturnPathPatternRequestMatcherType() {
    List<RequestMatcher> requestMatchers = this.matcherRegistry.requestMatchers(HttpMethod.GET);
    assertThat(requestMatchers).isNotEmpty();
    assertThat(requestMatchers).hasSize(1);
    assertThat(requestMatchers.get(0)).isExactlyInstanceOf(PathPatternRequestMatcher.class);
  }

  private static class TestRequestMatcherRegistry extends AbstractRequestMatcherRegistry<List<RequestMatcher>> {

    @Override
    protected List<RequestMatcher> chainRequestMatchers(List<RequestMatcher> requestMatchers) {
      return requestMatchers;
    }

  }

  @Configuration
  @EnableWebSecurity
  @EnableWebMvc
  static class MockMvcConfiguration {

  }

  private static final class SingleObjectProvider<T> implements ObjectProvider<T> {

    private final T object;

    private SingleObjectProvider(T object) {
      this.object = object;
    }

    @Override
    public Stream<T> stream() {
      return Stream.of(this.object);
    }

  }

}
