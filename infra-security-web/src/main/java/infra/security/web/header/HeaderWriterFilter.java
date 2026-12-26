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

package infra.security.web.header;

import java.util.List;

import infra.util.Assert;
import infra.security.web.util.OnCommittedResponseWrapper;
import infra.web.Filter;
import infra.web.FilterChain;
import infra.web.ServerHttpExchange;

/**
 * Filter implementation to add headers to the current response. Can be useful to add
 * certain headers which enable browser protection. Like X-Frame-Options, X-XSS-Protection
 * and X-Content-Type-Options.
 *
 * @author Marten Deinum
 * @author Josh Cummings
 * @author Ankur Pathak
 */
public class HeaderWriterFilter implements Filter {

  /**
   * The {@link HeaderWriter} to write headers to the response.
   * {@see CompositeHeaderWriter}
   */
  private final List<HeaderWriter> headerWriters;

  /**
   * Indicates whether to write the headers at the beginning of the request.
   */
  private boolean shouldWriteHeadersEagerly = false;

  /**
   * Creates a new instance.
   *
   * @param headerWriters the {@link HeaderWriter} instances to write out headers to the
   * {@link ServerHttpExchange}.
   */
  public HeaderWriterFilter(List<HeaderWriter> headerWriters) {
    Assert.notEmpty(headerWriters, "headerWriters cannot be null or empty");
    this.headerWriters = headerWriters;
  }

  @Override
  public void doFilter(ServerHttpExchange request, FilterChain chain) throws Exception {
    if (this.shouldWriteHeadersEagerly) {
      doHeadersBefore(request, chain);
    }
    else {
      doHeadersAfter(request, chain);
    }
  }

  private void doHeadersBefore(ServerHttpExchange request, FilterChain filterChain) throws Exception {
    writeHeaders(request);
    filterChain.doFilter(request);
  }

  private void doHeadersAfter(ServerHttpExchange request, FilterChain filterChain) throws Exception {
    HeaderWriterResponse headerWriterResponse = new HeaderWriterResponse(request);
    try {
      filterChain.doFilter(headerWriterResponse);
    }
    finally {
      headerWriterResponse.doWriteHeaders();
    }
  }

  void writeHeaders(ServerHttpExchange request) {
    for (HeaderWriter writer : this.headerWriters) {
      writer.writeHeaders(request);
    }
  }

  /**
   * Allow writing headers at the beginning of the request.
   *
   * @param shouldWriteHeadersEagerly boolean to allow writing headers at the beginning
   * of the request.
   */
  public void setShouldWriteHeadersEagerly(boolean shouldWriteHeadersEagerly) {
    this.shouldWriteHeadersEagerly = shouldWriteHeadersEagerly;
  }

  class HeaderWriterResponse extends OnCommittedResponseWrapper {

    HeaderWriterResponse(ServerHttpExchange request) {
      super(request);
    }

    @Override
    protected void onResponseCommitting() {
      HeaderWriterFilter.this.writeHeaders(delegate);
    }

    protected void doWriteHeaders() {
      if (isCommitted()) {
        return;
      }
      onResponseCommitting();
    }

  }

}
