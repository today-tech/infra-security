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

package infra.security.web.header.writers;

import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.Collections;

import infra.security.web.header.HeaderWriter;
import infra.web.ServerHttpExchange;

import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;

/**
 * Tests for class {@link CompositeHeaderWriter}/.
 *
 * @author Ankur Pathak
 */
public class CompositeHeaderWriterTests {

  @Test
  public void writeHeadersWhenConfiguredWithDelegatesThenInvokesEach() {
    ServerHttpExchange request = mock(ServerHttpExchange.class);
    HeaderWriter one = mock(HeaderWriter.class);
    HeaderWriter two = mock(HeaderWriter.class);
    CompositeHeaderWriter headerWriter = new CompositeHeaderWriter(Arrays.asList(one, two));
    headerWriter.writeHeaders(request);
    verify(one).writeHeaders(request);
    verify(two).writeHeaders(request);
  }

  @Test
  public void constructorWhenPassingEmptyListThenThrowsException() {
    assertThatIllegalArgumentException().isThrownBy(() -> new CompositeHeaderWriter(Collections.emptyList()));
  }

}
